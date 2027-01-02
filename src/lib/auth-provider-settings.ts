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
import { mergeEnvFile, undoEnvMerge } from '@/lib/env-file'
import { holdProjectEnvLock } from '@/lib/keyed-lock'
import {
  assertDistinctProjectFiles,
  isInsideDir,
  resolveProjectFile,
  writeFileAtomic,
  writeSecretFile,
} from '@/lib/secret-file'
import { getProjectsBasePath } from '@/lib/paths'
import { ServiceGroupError, projectIsUp, recreateServices, runUnlessDeleting } from '@/lib/service-groups'

/**
 * A project's social sign-in providers: read from, and applied to, the project's own environment.
 *
 * Unlike the AI key (which Studio never needs to hold), GoTrue reads its provider secret from its own
 * environment, so the secret has to live in the project's `.env`. It is never returned to a client.
 */

async function projectEnv(
  projectId: string
): Promise<{ slug: string; status: string | undefined; env: Record<string, string> } | null> {
  const project = await prisma.project.findUnique({
    where: { id: projectId },
    select: { slug: true, status: true, envVars: { select: { key: true, value: true } } },
  })
  if (!project) return null
  return {
    slug: project.slug,
    status: project.status,
    env: Object.fromEntries(project.envVars.map((e) => [e.key, e.value])),
  }
}

/**
 * `written`: files and records were changed before the save failed, so the change belongs in the audit log.
 * It comes with the reason: `recreateFailed` (the save went as far as recreating auth and that failed) or
 * `undoFailed` (the save was refused or failed, tried to put the files back, and that did not complete).
 * The audit entry repeats the reason (see `writeAuditFlags`), so a log reader does not take an undo that
 * failed for a recreate that failed.
 */
type Refused = { ok: false; error: string; status: number; written?: boolean; recreateFailed?: boolean; undoFailed?: boolean }

/** An undo that did not put everything back leaves changed files: the result says `written`, so the caller audits it. */
const unrestored = (restored: boolean): { written?: true; undoFailed?: true } =>
  restored ? {} : { written: true, undoFailed: true }

/** What the audit entry of a save that failed after writing says about why. No error text, no secret. */
export function writeAuditFlags(result: { recreateFailed?: boolean; undoFailed?: boolean }): Record<string, true> {
  return {
    ...(result.recreateFailed ? { recreateFailed: true } : {}),
    ...(result.undoFailed ? { undoFailed: true } : {}),
  }
}

/**
 * Recreate auth after the files and records were written. A failure is a 502 that says it was the
 * recreate: the change is real (`written`) and it is not an undo that failed.
 */
async function recreateAuth(dockerDir: string): Promise<string[] | Refused> {
  try {
    return await recreateServices(dockerDir, ['auth'], undefined, { alreadyLocked: true })
  } catch (err) {
    // Compose's own text names host paths and can quote .env values: the log has it, the caller does not.
    console.error('Auth settings save failed after the files were written:', err instanceof Error ? err.message : 'error')
    return {
      ok: false,
      status: 502,
      written: true,
      recreateFailed: true,
      error: 'The settings were written but auth could not be recreated. Save again to retry.',
    }
  }
}

const composeChangedRefusal: Refused = {
  ok: false,
  status: 409,
  error: "The project's docker-compose.yml was changed by another request while this was saved. Nothing was changed; save again.",
}

/**
 * Put docker-compose.yml back, but only if it is still what this save wrote. Other panel calls (enable a
 * service group, AI settings, function secrets) rewrite the same file outside the save's slot, and a
 * whole old file put back over their change would lose it. A file that is no longer ours is left alone
 * and false is returned, so the caller says the undo did not complete.
 */
async function undoComposeWrite(composePath: string, original: string, wrote: string): Promise<boolean> {
  const now = await readOptional(composePath)
  if (now === original) return true
  if (now !== wrote) return false
  await writeFileAtomic(composePath, original)
  return true
}

/**
 * A save recreates auth (`up -d --no-deps auth`), which STARTS a stopped container, and a paused
 * project resumes with `compose start`, which would not apply new settings. So settings are only
 * saved on an active project, and never while a delete owns it. Returns the refusal, or null.
 */
function lifecycleRefusal(status: string | undefined): Refused | null {
  if (status === 'active') return null
  return {
    ok: false,
    status: 409,
    error: `This project is ${status ?? 'not active'}; resume it before changing auth settings. Nothing was changed.`,
  }
}

/**
 * A save recreates auth only on a project whose containers are up. `status` is the panel's record,
 * not Docker's state (see projectIsUp), so Docker is asked inside the lifecycle slot, where no pause,
 * resume or delete can change the answer before the save is done. Returns the refusal, or null.
 */
async function notRunningRefusal(dockerDir: string): Promise<Refused | null> {
  try {
    if (await projectIsUp(dockerDir)) return null
  } catch (err) {
    // Docker gave no answer. Nothing has been written yet, so say that rather than guess "up".
    console.error('Auth settings save: cannot ask docker for the project state:', err instanceof Error ? err.message : 'error')
    return { ok: false, status: 503, error: 'Docker did not answer, so the project state is unknown. Nothing was changed.' }
  }
  return {
    ok: false,
    status: 409,
    error: "This project's containers are not running; deploy or resume it before changing auth settings. Nothing was changed.",
  }
}

/**
 * Run a save in the project's lifecycle slot. The task calls `markWritten` right before its FIRST
 * write. What a save did is a fact the save records, not something to read off the type of the error
 * that came next: after that mark ANY error (the data-path guard's refusal, a compose failure, a bug)
 * means files and records may have changed, so it is reported with a fixed text and `written`, which
 * the routes audit. Before the mark only the refusal to enter the slot because a delete owns the
 * project means "nothing was changed"; any other error is a plain failure that wrote nothing.
 */
async function inLifecycle<T extends { ok: boolean }>(
  dockerDir: string,
  task: (markWritten: () => void) => Promise<T>
): Promise<T | Refused> {
  let started = false
  let written = false
  try {
    return await runUnlessDeleting(dockerDir, () => {
      started = true
      return task(() => {
        written = true
      })
    })
  } catch (err) {
    if (!started && err instanceof ServiceGroupError) {
      return { ok: false, status: 409, error: 'The project is being deleted; nothing was changed.' }
    }
    if (written) {
      // Compose's own text names host paths and can quote .env values: the log has it, the caller does not.
      console.error('Auth settings save failed after the files were written:', err instanceof Error ? err.message : 'error')
      return {
        ok: false,
        status: 502,
        written: true,
        error: 'The settings were written but auth could not be recreated. Save again to retry.',
      }
    }
    throw err
  }
}

export async function readProviders(projectId: string): Promise<ProviderView[] | null> {
  const found = await projectEnv(projectId)
  if (!found) return null
  return providerViews(found.env, found.env.API_EXTERNAL_URL ?? '')
}

export type SaveProviderResult =
  | { ok: true; providers: ProviderView[]; recreated: string[] }
  | { ok: false; error: string; status: number; written?: boolean; recreateFailed?: boolean; undoFailed?: boolean }

export function saveProvider(projectId: string, input: ProviderInput): Promise<SaveProviderResult> {
  return serialised(projectId, async () => {
    const first = await projectEnv(projectId)
    if (!first) return { ok: false, error: 'No such project', status: 404 } as const
    const dockerDir = path.join(getProjectsBasePath(), first.slug, 'docker')
    return inLifecycle(dockerDir, (markWritten) => applyProvider(projectId, input, dockerDir, markWritten))
  })
}

async function applyProvider(
  projectId: string,
  input: ProviderInput,
  dockerDir: string,
  markWritten: () => void
): Promise<SaveProviderResult> {
  // Read again inside the project's lifecycle slot: a pause queued ahead of this save has run by now.
  const found = await projectEnv(projectId)
  if (!found) return { ok: false, error: 'No such project', status: 404 }
  const refused = lifecycleRefusal(found.status) ?? (await notRunningRefusal(dockerDir))
  if (refused) return refused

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

  // Files first, in one order, each replaced atomically: compose, then .env, then the records. A step
  // that fails puts back the files already written (and says so only when that worked), so a save is
  // never reported, or auth recreated, from files that did not land.
  const composePath = path.join(dockerDir, 'docker-compose.yml')
  const envPath = path.join(dockerDir, '.env')
  // Only a missing file is "absent". A read that fails (EMFILE, EIO, EACCES) refuses the save before
  // anything is written: treating it as absent would make the undo delete the file, or the merge
  // replace the project's .env with only this save's keys.
  let originalCompose: string | null
  try {
    originalCompose = await readOptional(composePath)
    await readOptional(envPath)
    await assertDistinctProjectFiles(composePath, envPath)
  } catch (err) {
    console.error('Provider save: cannot read the project files', (err as NodeJS.ErrnoException)?.code ?? 'error')
    return { ok: false, status: 500, error: "Could not read the project's files. Nothing was changed." }
  }
  let composeWritten = false
  let composeWrote = ''
  // What the merge read and wrote, so the undo can tell this save's lines from a later change.
  let envMerge: { before: string | null; after: string } | null = null
  const restoreFiles = async (): Promise<boolean> => {
    let ok = true
    if (composeWritten && originalCompose !== null) {
      await undoComposeWrite(composePath, originalCompose, composeWrote).then(
        (done) => {
          if (!done) ok = false
        },
        () => {
          ok = false
        }
      )
    }
    if (envMerge) {
      await undoEnvKeys(envPath, envMerge, Object.keys(entries)).catch(() => {
        ok = false
      })
    }
    return ok
  }
  const failed = async (what: string, err: unknown): Promise<Refused> => {
    console.error(`Provider save: cannot write ${what}`, (err as NodeJS.ErrnoException)?.code ?? 'error')
    const back = await restoreFiles()
    return {
      ok: false,
      status: 500,
      // An undo that did not put everything back leaves changed files, so the caller audits them.
      ...unrestored(back),
      error: back
        ? `Could not update the project's ${what}; the project's files were put back.`
        : `Could not update the project's ${what}, and the project's docker-compose.yml and .env may now differ from before; check them.`,
    }
  }

  // A project made before this feature has an auth service that would drop these variables.
  if (originalCompose !== null) {
    const ensured = ensureAuthProviderEnv(originalCompose)
    if (ensured !== originalCompose) {
      // Another panel call may have changed the file since it was read; writing what was derived from the
      // old read would undo that change. Nothing is written yet, so refuse.
      try {
        if ((await readOptional(composePath)) !== originalCompose) return composeChangedRefusal
      } catch (err) {
        console.error('Provider save: cannot read the project files', (err as NodeJS.ErrnoException)?.code ?? 'error')
        return { ok: false, status: 500, error: "Could not read the project's files. Nothing was changed." }
      }
      try {
        markWritten()
        composeWrote = ensured
        await writeFileAtomic(composePath, ensured)
        composeWritten = true
      } catch (err) {
        return failed('docker-compose.yml', err)
      }
    }
  }
  // The `.env` merge and the records are one step under the project's variable owner, so a pipeline
  // token writing a variable at the same time cannot leave the file and the records disagreeing. The
  // undo in `failed` runs inside it too. Held only for these two writes, never across the recreate.
  const releaseEnv = await holdProjectEnvLock(found.slug)
  try {
    try {
      markWritten()
      envMerge = await mergeEnvFile(envPath, entries)
    } catch (err) {
      return failed('.env', err)
    }

    // The database is the panel's record; the file is what Docker reads. Both, so they cannot drift.
    try {
      await writeRecords(projectId, entries)
    } catch (err) {
      return failed('settings record', err)
    }
  } finally {
    releaseEnv()
  }

  // Only the auth container is recreated; the database and the API stay up.
  const recreated = await recreateAuth(dockerDir)
  if (!Array.isArray(recreated)) return recreated

  const providers = providerViews(
    { ...found.env, ...Object.fromEntries(Object.entries(entries).filter(([, v]) => v !== null) as [string, string][]) },
    apiUrl
  )
  return { ok: true, providers, recreated }
}

async function readOptional(file: string): Promise<string | null> {
  // Dangling/looping links and links out of the project dir throw: they are not "absent".
  const real = await resolveProjectFile(file)
  if (real === null) return null
  try {
    return await fs.readFile(real, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * The records of a save, all or nothing: one transaction, so a failure part-way leaves none of them
 * (otherwise the provider view, read from the records, shows a setting auth does not run).
 */
async function writeRecords(projectId: string, entries: Record<string, string | null>): Promise<void> {
  const ops = Object.entries(entries)
    .filter((e): e is [string, string] => e[1] !== null)
    .map(([key, value]) =>
      prisma.projectEnvVar.upsert({
        where: { projectId_key: { projectId, key } },
        update: { value },
        create: { projectId, key, value },
      })
    )
  await prisma.$transaction(ops)
}

/**
 * Undo a `mergeEnvFile` of this save. If nobody touched `.env` since the merge, put the file back
 * byte for byte. Otherwise (a key rotation landed meanwhile) put back only the keys this save
 * wrote, into the current file. A read that fails throws: it is not "the file is gone". The read,
 * the comparison and the write are one step inside the file's queue (`undoEnvMerge`), so a merge by
 * another writer cannot land between them and be erased.
 */
async function undoEnvKeys(
  envPath: string,
  merge: { before: string | null; after: string },
  keys: string[]
): Promise<void> {
  await undoEnvMerge(envPath, merge, keys)
}

/**
 * The variables compose interpolates with: the panel process environment, and the project's `.env`
 * over it, read the way compose reads that file (inline comments, quotes, `${VAR}` inside it). The
 * panel's database records are NOT here: compose never sees them, only what is written to `.env`.
 */
async function projectVars(dockerDir: string): Promise<Record<string, string>> {
  const text = await readOptional(path.join(dockerDir, '.env'))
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
    if (resolved.some((f) => !isInsideDir(dockerDir, f))) {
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
  return effective ? viewFromRendered(effective) : fallback
}

/**
 * What auth runs, taken only from what compose renders for it. A managed key with no rendered value
 * is not set for auth, so it runs GoTrue's default: a dormant `.env` value that no line reads does
 * not count (it used to, which showed phone MFA on while auth ran it off).
 */
function viewFromRendered(rendered: Record<string, string>): MfaView {
  return mfaView(
    Object.fromEntries(
      Object.values(mfaKeys).flatMap((k) => (rendered[k] === undefined || rendered[k] === '' ? [] : [[k, rendered[k]]]))
    )
  )
}

const PARSE_BOOL = new Set(['1', 't', 'T', 'TRUE', 'true', 'True', '0', 'f', 'F', 'FALSE', 'false', 'False'])
const DECIMAL = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/

/**
 * The managed keys whose RAW rendered value auth cannot start with or the panel cannot show: a bool
 * that is not a Go `strconv.ParseBool` form (`on`, `yes`, `"true "`), or a cap that is not a finite
 * decimal (`inf`, `NaN`, `" 3"`). The view maps these to the default, so views alone cannot see them.
 */
function unusableRendered(rendered: Record<string, string>): string[] {
  return Object.values(mfaKeys).filter((k) => {
    const v = rendered[k]
    if (v === undefined || v === '') return false
    if (k === mfaKeys.maxFactors) return !DECIMAL.test(v) || !Number.isFinite(Number(v))
    return !PARSE_BOOL.has(v)
  })
}

const GOTRUE_DEFAULT: Record<string, string> = {
  [mfaKeys.totpEnroll]: 'true',
  [mfaKeys.totpVerify]: 'true',
  [mfaKeys.maxFactors]: '10',
  [mfaKeys.phoneEnroll]: 'false',
  [mfaKeys.phoneVerify]: 'false',
}

/** What GoTrue ends up with for a rendered value: unset or empty is its default, bools and numbers canonical. */
function effectiveValue(key: string, raw: string | undefined): string {
  if (raw === undefined || raw === '') return GOTRUE_DEFAULT[key]
  if (key === mfaKeys.maxFactors) return DECIMAL.test(raw) ? String(Number(raw)) : `invalid:${raw}`
  if (!PARSE_BOOL.has(raw)) return `invalid:${raw}`
  return ['1', 't', 'T', 'TRUE', 'true', 'True'].includes(raw) ? 'true' : 'false'
}

/** The managed keys (not in `except`) that run differently after the write than before it. */
function changedEffective(before: Record<string, string>, after: Record<string, string>, except: string[]): string[] {
  return Object.values(mfaKeys).filter(
    (k) => !except.includes(k) && effectiveValue(k, before[k]) !== effectiveValue(k, after[k])
  )
}

/** The settings of `want` that `got` (what compose renders for auth) does not match. */
function mfaMismatch(got: MfaView, want: Partial<Record<keyof MfaView, unknown>>): string[] {
  return (Object.keys(want) as (keyof MfaView)[]).filter((k) => got[k] !== want[k]).map(String)
}

export type SaveMfaResult =
  | { ok: true; mfa: MfaView; recreated: string[] }
  | { ok: false; error: string; status: number; written?: boolean; recreateFailed?: boolean; undoFailed?: boolean }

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
    const first = await projectEnv(projectId)
    if (!first) return { ok: false, error: 'No such project', status: 404 } as const
    const dockerDir = path.join(getProjectsBasePath(), first.slug, 'docker')
    return inLifecycle(dockerDir, async (markWritten) => {
      // The lifecycle slot first, then the variable owner. The owner is held from before the `.env`
      // merge until the records are written (released before auth is recreated): the post-condition
      // check below reads `.env` between the two, and a token write of an MFA key in that gap would
      // make the save judge, and undo, a file it did not write.
      const env = { release: await holdProjectEnvLock(first.slug) }
      try {
        return await applyMfa(projectId, body, dockerDir, markWritten, env)
      } finally {
        env.release()
      }
    })
  })
}

async function applyMfa(
  projectId: string,
  body: unknown,
  dockerDir: string,
  markWritten: () => void,
  env: { release: () => void }
): Promise<SaveMfaResult> {
  {
    // Read again inside the project's lifecycle slot: a pause queued ahead of this save has run by now.
    const found = await projectEnv(projectId)
    if (!found) return { ok: false, error: 'No such project', status: 404 } as const
    const refused = lifecycleRefusal(found.status) ?? (await notRunningRefusal(dockerDir))
    if (refused) return refused

    const composePath = path.join(dockerDir, 'docker-compose.yml')

    // A project made before this feature has an auth service that would drop these variables.
    let compose: string | null = null
    let crlf = false
    let vars: Record<string, string>
    let rawCompose: string | null
    try {
      rawCompose = await readOptional(composePath)
      await assertDistinctProjectFiles(composePath, path.join(dockerDir, '.env'))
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
    const currentView = running ? viewFromRendered(running) : current.view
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
    const originalCompose = compose === null ? null : crlf ? compose.replace(/\n/g, '\r\n') : compose
    // What the merge read and wrote, so a restore can tell its own lines from a concurrent change.
    let envMerge: { before: string | null; after: string } | null = null
    // The exact text this save puts in docker-compose.yml, or null when it writes nothing there.
    const composeWrote =
      compose !== null && ensured !== compose ? (crlf ? (ensured as string).replace(/\n/g, '\r\n') : (ensured as string)) : null
    const restore = async (): Promise<boolean> => {
      try {
        // Only while the file is still what this save wrote: another panel call may have changed it since.
        let composeBack = true
        if (composeWrote !== null && originalCompose !== null) {
          composeBack = await undoComposeWrite(composePath, originalCompose, composeWrote)
        }
        // No merge landed: .env is as it was. Otherwise undo only this save's keys (or, if nobody
        // touched the file since, put it back byte for byte).
        if (envMerge) await undoEnvKeys(envPath, envMerge, Object.keys(entries))
        return composeBack
      } catch (err) {
        console.error('MFA save: cannot restore the project files', (err as NodeJS.ErrnoException).code)
        return false
      }
    }
    const notRestored = " The project's docker-compose.yml and .env may now differ from before; check them."
    if (composeWrote !== null) {
      // `docker compose config` above can take seconds, and another panel call may have changed the file
      // meanwhile: writing what was derived from the old read would undo that change. Nothing is written
      // yet, so refuse.
      try {
        if ((await readOptional(composePath)) !== rawCompose) return composeChangedRefusal
      } catch (err) {
        console.error('MFA save: cannot read docker-compose.yml', (err as NodeJS.ErrnoException).code)
        return { ok: false, status: 500, error: "Could not read the project's compose files. Nothing was changed." } as const
      }
      try {
        markWritten()
        await writeFileAtomic(composePath, composeWrote)
      } catch (err) {
        // Permissions or a full disk: auth would still drop the variables, so this is not a success.
        console.error('MFA save: cannot write docker-compose.yml', (err as NodeJS.ErrnoException).code)
        return { ok: false, status: 500, error: "Could not update the project's docker-compose.yml" } as const
      }
    }
    try {
      markWritten()
      envMerge = await mergeEnvFile(envPath, entries)
    } catch (err) {
      console.error('MFA save: cannot write .env', (err as NodeJS.ErrnoException).code)
      const back = await restore()
      return {
        ok: false,
        status: 500,
        ...unrestored(back),
        error: back ? "Could not update the project's .env; the project's files were put back." : `Could not update the project's .env.${notRestored}`,
      } as const
    }

    // Post-condition, with compose as the source of truth: what it now renders for auth must be what
    // was asked for. Any file, `.env` quirk or tag the panel's own reading missed shows up here, and
    // the save is undone before auth is touched.
    const rendered = await effectiveServiceEnv(dockerDir, 'auth')
    // Every managed setting, not only the ones sent: what was not sent must run as it ran before the
    // write (a dormant `.env` value that the new line reads must not change it), what was sent as asked.
    const want: MfaView = { ...currentView, ...Object.fromEntries(sent.map((k) => [k, checked.value[k]])) }
    let got: MfaView
    if (rendered) {
      got = viewFromRendered(rendered)
    } else if (running) {
      // Compose answered before the write and not after it: the file no longer renders. Undo.
      const back = await restore()
      return {
        ok: false,
        status: 409,
        ...unrestored(back),
        error: `Compose cannot render this project's auth service after the change${back ? ', so nothing was changed' : ''}. Check the project's compose files.${back ? '' : notRestored}`,
      } as const
    } else {
      // Compose cannot be asked (docker missing, timeout): fail closed on the panel's own reading of the
      // files it just wrote, so a save is never reported on the strength of nothing.
      try {
        got = mfaViewFromCompose(ensured, await projectVars(dockerDir)).view
      } catch (err) {
        console.error('MFA save: cannot read .env to check the save', (err as NodeJS.ErrnoException).code)
        const back = await restore()
        return {
          ok: false,
          status: 500,
          ...unrestored(back),
          error: `Could not check the saved settings${back ? '; the project\'s files were put back' : `.${notRestored}`}`,
        } as const
      }
    }
    const bad = mfaMismatch(got, want)
    if (rendered) {
      // Raw strings, not views: a view turns an unparsable value into the default and hides it. The keys
      // that were not sent must render exactly what they rendered before.
      bad.push(...unusableRendered(rendered))
      if (running) {
        const sentKeys = sent.map((k) => mfaEnvEntries(checked.value, [k])).flatMap((e) => Object.keys(e))
        bad.push(...changedEffective(running, rendered, sentKeys))
      }
    }
    if (bad.length > 0 || (got.totpEnrollEnabled && !got.totpVerifyEnabled)) {
      const back = await restore()
      return {
        ok: false,
        status: 409,
        ...unrestored(back),
        error: `Compose would run auth with a different ${bad.join(', ') || 'TOTP verification'} than intended${back ? ', so nothing was changed' : ''}. Check this project's compose files and .env for a leftover GOTRUE_MFA_* or MFA_* value.${back ? '' : notRestored}`,
      } as const
    }

    // The database is the panel's record; the file is what Docker reads. Both, so they cannot drift.
    try {
      await writeRecords(projectId, entries)
    } catch (err) {
      // The files are written and auth is not recreated from them: put them back, so the project is
      // not left with settings on disk that nothing runs.
      console.error('MFA save: cannot write the settings record', err instanceof Error ? err.name : 'error')
      const back = await restore()
      return {
        ok: false,
        status: 500,
        ...unrestored(back),
        error: back ? "Could not record the settings; the project's files were put back." : `Could not record the settings.${notRestored}`,
      } as const
    }

    // The files and records are written: the variable owner is not needed for the recreate.
    env.release()
    const recreated = await recreateAuth(dockerDir)
    if (!Array.isArray(recreated)) return recreated
    return { ok: true, mfa: got, recreated } as const
  }
}
