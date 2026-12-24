import fs from 'node:fs/promises'
import path from 'node:path'

import {
  type ProviderInput,
  type ProviderView,
  ensureAuthMfaEnv,
  mfaComposeBlockers,
  mfaComposeStructureProblem,
  ensureAuthProviderEnv,
  mfaEnvEntries,
  mfaKeys,
  mfaView,
  mfaViewFromCompose,
  normaliseEol,
  parseComposeEnvFile,
  type MfaView,
  validateMfaInput,
  providerEnvEntries,
  providerKeys,
  providerViews,
  validateProviderInput,
} from '@/lib/auth-providers'
import { effectiveServiceEnv } from '@/lib/compose-config'
import { prisma } from '@/lib/db'
import { mergeEnvFile } from '@/lib/env-file'
import { writeSecretFile } from '@/lib/secret-file'
import { getProjectsBasePath } from '@/lib/paths'
import { recreateServices } from '@/lib/service-groups'

/**
 * A project's social sign-in providers: read from, and applied to, the project's own environment.
 *
 * Unlike the AI key (which Studio never needs to hold), GoTrue reads its provider secret from its own
 * environment, so the secret has to live in the project's `.env`. It is never returned to a client.
 */

async function projectEnv(projectId: string): Promise<{ slug: string; env: Record<string, string> } | null> {
  const project = await prisma.project.findUnique({
    where: { id: projectId },
    select: { slug: true, envVars: { select: { key: true, value: true } } },
  })
  if (!project) return null
  return { slug: project.slug, env: Object.fromEntries(project.envVars.map((e) => [e.key, e.value])) }
}

export async function readProviders(projectId: string): Promise<ProviderView[] | null> {
  const found = await projectEnv(projectId)
  if (!found) return null
  return providerViews(found.env, found.env.API_EXTERNAL_URL ?? '')
}

export type SaveProviderResult =
  | { ok: true; providers: ProviderView[]; recreated: string[] }
  | { ok: false; error: string; status: number }

export function saveProvider(projectId: string, input: ProviderInput): Promise<SaveProviderResult> {
  return serialised(projectId, () => applyProvider(projectId, input))
}

async function applyProvider(projectId: string, input: ProviderInput): Promise<SaveProviderResult> {
  const found = await projectEnv(projectId)
  if (!found) return { ok: false, error: 'No such project', status: 404 }

  const keys = providerKeys(input.provider)
  const invalid = validateProviderInput(input, {
    hasSecret: Boolean(found.env[keys.secret]),
    hasClientId: Boolean(found.env[keys.clientId]),
  })
  if (invalid) return { ok: false, error: invalid, status: 400 }

  const apiUrl = found.env.API_EXTERNAL_URL
  if (!apiUrl) {
    return { ok: false, error: 'This project has no public API URL yet; deploy it first.', status: 409 }
  }

  const entries = providerEnvEntries(input, apiUrl)

  // The database is the panel's record; the file is what Docker reads. Both, so they cannot drift.
  for (const [key, value] of Object.entries(entries)) {
    if (value === null) continue
    await prisma.projectEnvVar.upsert({
      where: { projectId_key: { projectId, key } },
      update: { value },
      create: { projectId, key, value },
    })
  }

  const dockerDir = path.join(getProjectsBasePath(), found.slug, 'docker')
  await mergeEnvFile(path.join(dockerDir, '.env'), entries)

  // A project made before this feature has an auth service that would drop these variables.
  const composePath = path.join(dockerDir, 'docker-compose.yml')
  try {
    const compose = await fs.readFile(composePath, 'utf8')
    const ensured = ensureAuthProviderEnv(compose)
    if (ensured !== compose) await fs.writeFile(composePath, ensured)
  } catch {
    // No compose on disk: the recreate below finds no auth service and reports that.
  }

  // Only the auth container is recreated; the database and the API stay up.
  const recreated = await recreateServices(dockerDir, ['auth'])

  const providers = providerViews(
    { ...found.env, ...Object.fromEntries(Object.entries(entries).filter(([, v]) => v !== null) as [string, string][]) },
    apiUrl
  )
  return { ok: true, providers, recreated }
}

async function readOptional(file: string): Promise<string | null> {
  try {
    return await fs.readFile(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * The variables compose interpolates with: the panel process environment, and the project's `.env`
 * over it, read the way compose reads that file (inline comments, quotes, `${VAR}` inside it). The
 * panel's database records are NOT here: compose never sees them, only what is written to `.env`.
 */
async function projectVars(dockerDir: string): Promise<Record<string, string>> {
  const text = await readOptional(path.join(dockerDir, '.env')).catch(() => null)
  const panel = Object.fromEntries(Object.entries(process.env).filter((e): e is [string, string] => e[1] !== undefined))
  return { ...panel, ...(text === null ? {} : parseComposeEnvFile(text, panel)) }
}

const MANAGED_MFA_KEY = new RegExp(`\\b(${Object.values(mfaKeys).join('|')})\\b`)

/**
 * Compose merges every file it loads, and a managed key in any of them beats the line the panel writes
 * in docker-compose.yml. The panel edits only that file, so a project where another file could decide
 * the value is refused (with the reason) instead of reporting a save that auth does not run.
 * Returns the reason, or null when docker-compose.yml is all that matters for the MFA keys.
 */
async function composeFilesProblem(dockerDir: string, vars: Record<string, string>): Promise<string | null> {
  for (const name of ['compose.yaml', 'compose.yml']) {
    if ((await readOptional(path.join(dockerDir, name))) !== null) {
      return `has a ${name}, which compose loads instead of docker-compose.yml`
    }
  }
  let names = [
    'docker-compose.override.yml',
    'docker-compose.override.yaml',
    'compose.override.yml',
    'compose.override.yaml',
  ]
  if (vars.COMPOSE_FILE) {
    const sep = vars.COMPOSE_PATH_SEPARATOR || ':'
    const listed = vars.COMPOSE_FILE.split(sep).filter(Boolean)
    const resolved = listed.map((f) => path.resolve(dockerDir, f))
    if (resolved.some((f) => path.relative(dockerDir, f).startsWith('..'))) {
      return 'sets COMPOSE_FILE to a file outside the project'
    }
    if (!resolved.includes(path.join(dockerDir, 'docker-compose.yml'))) {
      return 'sets COMPOSE_FILE without docker-compose.yml'
    }
    names = [...names, ...listed.filter((f) => path.resolve(dockerDir, f) !== path.join(dockerDir, 'docker-compose.yml'))]
  }
  for (const name of names) {
    const text = await readOptional(path.join(dockerDir, name))
    if (text === null) continue
    if (text.split('\n').some((l) => !l.trimStart().startsWith('#') && MANAGED_MFA_KEY.test(l))) {
      return `sets an MFA variable in ${name}, which overrides docker-compose.yml`
    }
  }
  return null
}

export async function readMfa(projectId: string): Promise<MfaView | null> {
  const found = await projectEnv(projectId)
  if (!found) return null
  const dockerDir = path.join(getProjectsBasePath(), found.slug, 'docker')
  const raw = await readOptional(path.join(dockerDir, 'docker-compose.yml')).catch(() => null)
  const compose = raw === null ? null : normaliseEol(raw)
  // Compose is the source of truth for what auth runs; the panel's own reading is the fallback.
  const fallback = mfaViewFromCompose(compose, await projectVars(dockerDir)).view
  const effective = await effectiveServiceEnv(dockerDir, 'auth')
  return effective ? viewFromRendered(effective, fallback) : fallback
}

/**
 * What auth runs, with compose as the source of truth for every variable it renders. A managed key
 * compose does not render has no line yet: the save adds one reading the project variables, so the
 * panel's own reading (`fallback`) stands for it.
 */
function viewFromRendered(rendered: Record<string, string>, fallback: MfaView): MfaView {
  const has = (k: string) => rendered[k] !== undefined && rendered[k] !== ''
  const got = mfaView(Object.fromEntries(Object.values(mfaKeys).flatMap((k) => (rendered[k] === undefined ? [] : [[k, rendered[k]]]))))
  return {
    totpEnrollEnabled: has(mfaKeys.totpEnroll) ? got.totpEnrollEnabled : fallback.totpEnrollEnabled,
    totpVerifyEnabled: has(mfaKeys.totpVerify) ? got.totpVerifyEnabled : fallback.totpVerifyEnabled,
    maxEnrolledFactors: has(mfaKeys.maxFactors) ? got.maxEnrolledFactors : fallback.maxEnrolledFactors,
    phoneEnabled: has(mfaKeys.phoneEnroll) || has(mfaKeys.phoneVerify) ? got.phoneEnabled : fallback.phoneEnabled,
  }
}

/** The settings of `want` that `got` (what compose renders for auth) does not match. */
function mfaMismatch(got: MfaView, want: Partial<Record<keyof MfaView, unknown>>): string[] {
  return (Object.keys(want) as (keyof MfaView)[]).filter((k) => got[k] !== want[k]).map(String)
}

export type SaveMfaResult =
  | { ok: true; mfa: MfaView; recreated: string[] }
  | { ok: false; error: string; status: number }

// Saves for one project (provider or MFA) must not interleave their read-merge-write of `.env` and
// compose, nor their recreate of the auth container.
const saving = new Map<string, Promise<unknown>>()

function serialised<T>(projectId: string, task: () => Promise<T>): Promise<T> {
  const run = (saving.get(projectId) ?? Promise.resolve()).then(task, task)
  const tail = run.catch(() => undefined)
  saving.set(projectId, tail)
  void tail.then(() => {
    if (saving.get(projectId) === tail) saving.delete(projectId)
  })
  return run
}

/**
 * Change a project's MFA settings and recreate only its auth container. `body` is the raw request
 * body: it is validated here so every caller (panel route, platform route) applies the same rules.
 */
const MFA_SETTING_KEYS = ['totpEnrollEnabled', 'totpVerifyEnabled', 'maxEnrolledFactors'] as const

export function saveMfa(projectId: string, body: unknown): Promise<SaveMfaResult> {
  return serialised(projectId, async () => {
    const found = await projectEnv(projectId)
    if (!found) return { ok: false, error: 'No such project', status: 404 } as const

    const dockerDir = path.join(getProjectsBasePath(), found.slug, 'docker')
    const composePath = path.join(dockerDir, 'docker-compose.yml')

    // A project made before this feature has an auth service that would drop these variables.
    let compose: string | null = null
    let crlf = false
    let vars: Record<string, string>
    try {
      const rawCompose = await readOptional(composePath)
      crlf = rawCompose !== null && rawCompose.includes('\r\n')
      compose = rawCompose === null ? null : normaliseEol(rawCompose)
      vars = await projectVars(dockerDir)
    } catch (err) {
      // No compose on disk: the recreate below finds no auth service and reports that.
      console.error('MFA save: cannot read the project files', (err as NodeJS.ErrnoException).code)
      return { ok: false, status: 500, error: "Could not read the project's docker-compose.yml" } as const
    }

    // What auth runs now, read the way compose reads it (defaults, hard-coded values), not just the panel's variables.
    const current = mfaViewFromCompose(compose, vars)
    // Compose itself, when it can be asked, decides what auth runs now (every file, `.env` quirk, tag).
    const running = await effectiveServiceEnv(dockerDir, 'auth')
    const currentView = running ? viewFromRendered(running, current.view) : current.view
    const checked = validateMfaInput(body, currentView)
    if (!checked.ok) return { ok: false, error: checked.error, status: 400 } as const

    // Only what the caller sent: a partial save must not rewrite settings it did not mention.
    const sent = MFA_SETTING_KEYS.filter((k) => k in (body as Record<string, unknown>))
    const entries = mfaEnvEntries(checked.value, sent)

    let otherFiles: string | null
    try {
      otherFiles = compose === null ? null : await composeFilesProblem(dockerDir, vars)
    } catch (err) {
      console.error('MFA save: cannot read a compose file', (err as NodeJS.ErrnoException).code)
      return { ok: false, status: 500, error: "Could not read the project's compose files" } as const
    }
    if (otherFiles) {
      return {
        ok: false,
        status: 409,
        error: `This project ${otherFiles}, so MFA settings saved here might not reach auth. Remove that, then save again.`,
      } as const
    }
    if (current.unresolved.length > 0) {
      return {
        ok: false,
        status: 409,
        error: `The auth service in this project's docker-compose.yml sets ${current.unresolved.join(', ')} in a form the panel cannot evaluate. Make it a plain value or a \${VAR:-default}, then save again.`,
      } as const
    }
    let ensured = compose
    if (compose !== null) {
      const problem = mfaComposeStructureProblem(compose)
      if (problem) {
        return {
          ok: false,
          status: 409,
          error: `This project's docker-compose.yml ${problem}, so MFA settings saved here would not reach auth. Fix the file, then save again.`,
        } as const
      }
      const blockers = mfaComposeBlockers(compose)
      if (blockers.length > 0) {
        return {
          ok: false,
          status: 409,
          error: `The auth service in this project's docker-compose.yml sets ${blockers.join(', ')} in a form the panel cannot manage. Make it read the panel's variable or remove the line, then save again.`,
        } as const
      }
      ensured = ensureAuthMfaEnv(compose)
    }

    // Compose first: if it cannot be written nothing else has changed, and the save is refused.
    const envPath = path.join(dockerDir, '.env')
    const originalEnv = await readOptional(envPath).catch(() => null)
    const originalCompose = compose === null ? null : crlf ? compose.replace(/\n/g, '\r\n') : compose
    const restore = async () => {
      try {
        if (originalCompose !== null && ensured !== compose) await fs.writeFile(composePath, originalCompose)
        if (originalEnv === null) await fs.rm(envPath, { force: true })
        else await writeSecretFile(envPath, originalEnv)
      } catch (err) {
        console.error('MFA save: cannot restore the project files', (err as NodeJS.ErrnoException).code)
      }
    }
    if (compose !== null && ensured !== compose) {
      try {
        await fs.writeFile(composePath, crlf ? (ensured as string).replace(/\n/g, '\r\n') : (ensured as string))
      } catch (err) {
        // Permissions or a full disk: auth would still drop the variables, so this is not a success.
        console.error('MFA save: cannot write docker-compose.yml', (err as NodeJS.ErrnoException).code)
        return { ok: false, status: 500, error: "Could not update the project's docker-compose.yml" } as const
      }
    }
    try {
      await mergeEnvFile(envPath, entries)
    } catch (err) {
      console.error('MFA save: cannot write .env', (err as NodeJS.ErrnoException).code)
      await restore()
      return { ok: false, status: 500, error: "Could not update the project's .env" } as const
    }

    // Post-condition, with compose as the source of truth: what it now renders for auth must be what
    // was asked for. Any file, `.env` quirk or tag the panel's own reading missed shows up here, and
    // the save is undone before auth is touched.
    const rendered = await effectiveServiceEnv(dockerDir, 'auth')
    {
      // Compose cannot be asked (docker missing, timeout): fail closed on the panel's own reading of the
      // files it just wrote, so a save is never reported on the strength of nothing.
      const got = rendered
        ? viewFromRendered(rendered, checked.value as MfaView)
        : mfaViewFromCompose(ensured, await projectVars(dockerDir)).view
      const want = Object.fromEntries(sent.map((k) => [k, checked.value[k]]))
      const bad = mfaMismatch(got, want)
      if (bad.length > 0 || got.totpEnrollEnabled !== checked.value.totpEnrollEnabled && got.totpEnrollEnabled && !got.totpVerifyEnabled) {
        await restore()
        return {
          ok: false,
          status: 409,
          error: `Compose would run auth with a different ${bad.join(', ') || 'TOTP verification'} than saved, so nothing was changed. Check this project's compose files and .env for another definition.`,
        } as const
      }
    }

    // The database is the panel's record; the file is what Docker reads. Both, so they cannot drift.
    for (const [key, value] of Object.entries(entries)) {
      await prisma.projectEnvVar.upsert({
        where: { projectId_key: { projectId, key } },
        update: { value },
        create: { projectId, key, value },
      })
    }

    const recreated = await recreateServices(dockerDir, ['auth'])
    // Report what auth will run: the saved compose and variables, read back the way compose reads them.
    const after = mfaViewFromCompose(ensured, { ...vars, ...entries }).view
    return { ok: true, mfa: after, recreated } as const
  })
}
