import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { load } from 'js-yaml'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases, round 4: compose shapes where the `auth` block or its `environment:` block is
 * found in the wrong place, and a value that starts with the panel's variable but is not only that.
 *
 * - A comment at column 0 or at the service indent inside `environment:` is valid YAML (comments are
 *   free-form), but the block scan treats it as the end of the auth service. Keys after it then look
 *   missing, get added a second time, and the file stops parsing ("duplicated mapping key"), which
 *   breaks every compose command on the project.
 * - `environment:` nested in an extension field (`x-notes:`) of the auth service is matched first, so
 *   the variables go into the extension and never reach the container. The save still returns 200.
 * - `${GOTRUE_MFA_X:-true}${SUFFIX:-x}` passes the outermost-variable check because `.*` spans both
 *   expressions. With the panel's `false` it renders `falsex`, and GoTrue v2.200.0 refuses to boot:
 *   "converting 'falsex' to type bool".
 *
 * Same rule as round 3: a save either refuses (status >= 400, compose untouched, nothing recreated)
 * or reports success and auth then runs the saved value. The compose file must stay valid YAML.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  dir: '',
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind },
    projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/service-groups', () => ({ recreateServices: mocks.recreate, projectIsUp: async () => true, runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(), ServiceGroupError: class ServiceGroupError extends Error {} }))

import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'

type Compose = { services: Record<string, { environment?: Record<string, unknown> | string[] }> }

/** `${A}`, `${A:-d}`, nested `${A:-${B:-d}}` resolved against an env map (compose semantics). */
function interpolate(value: string, vars: Record<string, string>): string {
  let out = value
  for (let i = 0; i < 6; i++) {
    out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^${}]*))?\}/g, (_m, name: string, def?: string) =>
      vars[name] !== undefined && vars[name] !== '' ? vars[name] : (def ?? '')
    )
  }
  return out
}

function envMap(text: string): Record<string, string> {
  return Object.fromEntries(
    text
      .split('\n')
      .map((l) => /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(l))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1], m[2]])
  )
}

const docker = () => path.join(mocks.dir, 'acme', 'docker')
const composeText = () => fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')

/** What the auth container gets for `key`, after parsing the compose file as YAML like compose does. */
async function effective(key: string): Promise<string | undefined> {
  const compose = load(await composeText()) as Compose
  const env = compose.services.auth?.environment
  const vars = envMap(await fsp.readFile(path.join(docker(), '.env'), 'utf8'))
  let raw: unknown
  if (Array.isArray(env)) raw = env.find((e) => e.startsWith(`${key}=`))?.slice(key.length + 1)
  else raw = env?.[key]
  return raw === undefined || raw === null ? undefined : interpolate(String(raw), vars)
}

let envVars: Array<{ key: string; value: string }>

async function setup(compose: string, env: Record<string, string>) {
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), compose)
  const lines = Object.entries(env).map(([k, v]) => `${k}=${v}`)
  await fsp.writeFile(path.join(docker(), '.env'), ['POSTGRES_PASSWORD=keepme', ...lines].join('\n') + '\n')
  envVars = Object.entries(env).map(([key, value]) => ({ key, value }))
}

/** A save that reports success must be what auth runs with; a refusal must leave docker alone. */
async function expectHonest(
  r: { ok: boolean; status?: number },
  key: string,
  saved: string,
  before: string
): Promise<void> {
  const text = await composeText()
  expect(() => load(text), 'compose file must stay valid YAML').not.toThrow()
  if (r.ok) {
    expect(await effective(key)).toBe(saved)
  } else {
    expect(r.status).toBeGreaterThanOrEqual(400)
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(text).toBe(before)
  }
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-attack-r4-'))
  await fsp.mkdir(docker(), { recursive: true })
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: 'acme', status: 'active', envVars: [...envVars] }))
  mocks.upsert.mockReset().mockImplementation(async (a: { create: { key: string; value: string } }) => {
    envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }]
  })
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
})

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

describe('round 4: where the auth and environment blocks end, and what reads the panel variable', () => {
  it('a column-0 comment inside environment: does not end the auth block (no duplicated keys)', async () => {
    // Live: `docker compose config` on the saved file fails with
    // `mapping key "GOTRUE_MFA_MAX_ENROLLED_FACTORS" already defined`.
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
# MFA, managed by ops
      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 5
  rest:
    image: postgrest
`
    await setup(compose, {})

    const r = await saveMfa('p1', { maxEnrolledFactors: 3 })

    await expectHonest(r, 'GOTRUE_MFA_MAX_ENROLLED_FACTORS', '3', compose)
  })

  it('a comment at the service indent inside environment: does not end the auth block', async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  # TOTP off until the app supports it
      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "false"
      GOTRUE_MFA_TOTP_VERIFY_ENABLED: "false"
  rest:
    image: postgrest
`
    await setup(compose, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: true, totpVerifyEnabled: true })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'true', compose)
  })

  it('a comment inside environment: does not make a provider save duplicate keys either', async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
# Social sign-in
      GOTRUE_EXTERNAL_GITHUB_ENABLED: \${GOTRUE_EXTERNAL_GITHUB_ENABLED:-false}
  rest:
    image: postgrest
`
    await setup(compose, { API_EXTERNAL_URL: 'https://api.example.test' })

    const r = await saveProvider('p1', { provider: 'github', enabled: false })

    await expectHonest(r, 'GOTRUE_EXTERNAL_GITHUB_ENABLED', 'false', compose)
  })

  it('an environment: key nested in an extension field of auth is not taken for the service environment', async () => {
    // Compose accepts `x-*` keys in a service and ignores them. Today the variables are added under
    // `x-notes.environment`, the save returns 200, and auth never sees them.
    const compose = `services:
  auth:
    image: supabase/gotrue
    x-notes:
      environment:
        owner: platform-team
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
`
    await setup(compose, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', compose)
  })

  it('a value that starts with the panel variable and appends more is not treated as reading it', async () => {
    // `.*` in the outermost-variable check spans `true}${SUFFIX:-x`. Live: compose renders `falsex`
    // and supabase/gotrue:v2.200.0 exits with "converting 'falsex' to type bool".
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_MFA_TOTP_ENROLL_ENABLED: \${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-true}\${SUFFIX:-x}
  rest:
    image: postgrest
`
    await setup(compose, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', compose)
  })

  it('two variables side by side (${GOTRUE_MFA_X:-a}${GOTRUE_MFA_X:-b}) are not one outermost expression', async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_MFA_MAX_ENROLLED_FACTORS: \${GOTRUE_MFA_MAX_ENROLLED_FACTORS:-1}\${GOTRUE_MFA_MAX_ENROLLED_FACTORS:-0}
  rest:
    image: postgrest
`
    await setup(compose, {})

    const r = await saveMfa('p1', { maxEnrolledFactors: 3 })

    await expectHonest(r, 'GOTRUE_MFA_MAX_ENROLLED_FACTORS', '3', compose)
  })
})
