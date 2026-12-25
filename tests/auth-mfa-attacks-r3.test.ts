import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { load } from 'js-yaml'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases, round 3: compose shapes that are valid YAML and that compose accepts, but
 * that the line-based rewrite does not see (4-space indentation, a comment after `auth:` or
 * `environment:`, a quoted service key, a flow-map or env_file-only environment), and lines that
 * mention the panel's variable without it being the value that wins. The rule every case checks: a
 * save either refuses (status >= 400, nothing recreated) or reports success and auth then runs the
 * saved value. The compose file must stay valid YAML in both cases.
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

import { saveMfa } from '@/lib/auth-provider-settings'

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

const STOCK = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
      # Uncomment to configure multi-factor authentication (MFA).
      # GOTRUE_MFA_TOTP_ENROLL_ENABLED: \${MFA_TOTP_ENROLL_ENABLED}
      # GOTRUE_MFA_TOTP_VERIFY_ENABLED: \${MFA_TOTP_VERIFY_ENABLED}
      # GOTRUE_MFA_PHONE_ENROLL_ENABLED: \${MFA_PHONE_ENROLL_ENABLED}
      # GOTRUE_MFA_PHONE_VERIFY_ENABLED: \${MFA_PHONE_VERIFY_ENABLED}
      # GOTRUE_MFA_MAX_ENROLLED_FACTORS: \${MFA_MAX_ENROLLED_FACTORS}
  rest:
    image: postgrest
    environment:
      PGRST_DB_SCHEMAS: public
`

let envVars: Array<{ key: string; value: string }>

async function setup(compose: string, env: Record<string, string>) {
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), compose)
  const lines = Object.entries(env).map(([k, v]) => `${k}=${v}`)
  await fsp.writeFile(path.join(docker(), '.env'), ['POSTGRES_PASSWORD=keepme', ...lines].join('\n') + '\n')
  envVars = Object.entries(env).map(([key, value]) => ({ key, value }))
}

/** A save that reports success must be what auth runs with; a refusal must leave docker alone. */
async function expectHonest(
  r: Awaited<ReturnType<typeof saveMfa>>,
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
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-attack-r3-'))
  await fsp.mkdir(docker(), { recursive: true })
  await setup(STOCK, {})
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: 'acme', status: 'active', envVars: [...envVars] }))
  mocks.upsert.mockReset().mockImplementation(async (a: { create: { key: string; value: string } }) => {
    envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }]
  })
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
})

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

describe('round 3: compose shapes the line rewrite does not see', () => {
  it('a compose file indented with 4 spaces stays valid YAML and auth runs the saved value', async () => {
    // Live: `docker compose config` on the rewritten file fails with "mapping values are not allowed
    // in this context", so every compose command on the project breaks after one MFA save.
    const four = STOCK.split('\n')
      .map((l) => l.replace(/^( +)/, (s) => s + s))
      .join('\n')
    await setup(four, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', four)
  })

  it('a comment after `environment:` does not turn the save into a silent no-op', async () => {
    const commented = STOCK.replace('    environment:\n      GOTRUE_API_HOST', '    environment: # GoTrue settings\n      GOTRUE_API_HOST')
    await setup(commented, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', commented)
  })

  it('a comment after the `auth:` service key does not turn the save into a silent no-op', async () => {
    const commented = STOCK.replace('\n  auth:\n', '\n  auth: # GoTrue\n')
    await setup(commented, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', commented)
  })

  it('a quoted service key ("auth":) does not turn the save into a silent no-op', async () => {
    const quoted = STOCK.replace('\n  auth:\n', '\n  "auth":\n')
    await setup(quoted, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', quoted)
  })

  it('an auth service configured only through env_file is refused or given the variables, never "saved" and ignored', async () => {
    // The project `.env` is only used for interpolation; it does not reach a container by itself.
    const envFileOnly = `services:\n  auth:\n    image: supabase/gotrue\n    env_file: auth.env\n  rest:\n    image: postgrest\n`
    await setup(envFileOnly, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', envFileOnly)
  })
})

describe('round 3: a line that mentions the panel variable without it winning', () => {
  it('an operator variable whose name starts with the panel key is not mistaken for the panel key', async () => {
    const prefixed = STOCK.replace(
      '# GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${MFA_MAX_ENROLLED_FACTORS}',
      'GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${GOTRUE_MFA_MAX_ENROLLED_FACTORS_OVERRIDE:-5}'
    )
    await setup(prefixed, {})

    const r = await saveMfa('p1', { maxEnrolledFactors: 3 })

    await expectHonest(r, 'GOTRUE_MFA_MAX_ENROLLED_FACTORS', '3', prefixed)
  })

  it('the panel variable nested under another variable is not treated as the value that wins', async () => {
    const nested = STOCK.replace(
      '# GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}',
      'GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${AUTH_MFA_ENROLL:-${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-true}}'
    )
    await setup(nested, { AUTH_MFA_ENROLL: 'true' })

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    await expectHonest(r, 'GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'false', nested)
  })
})
