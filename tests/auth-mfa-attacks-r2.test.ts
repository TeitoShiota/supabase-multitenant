import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { load } from 'js-yaml'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases, round 2: compose files an operator really has (quoted or defaulted stock
 * lines, a hard-coded value, list-form environment, another service that depends on auth), partial
 * saves, and a compose file the panel cannot write. The rule every case checks: a save that reports
 * success must be what the auth container runs with, and must not change what the caller did not send.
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
import { ensureAuthMfaEnv, mfaView } from '@/lib/auth-providers'

type Compose = { services: Record<string, { environment?: Record<string, unknown> | string[] }> }

/** `${A}`, `${A:-d}`, nested `${A:-${B:-d}}` resolved against an env map (compose semantics). */
function interpolate(value: string, vars: Record<string, string>): string {
  let out = value
  for (let i = 0; i < 5; i++) {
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

/** What the auth container gets for `key`: the compose file is parsed as YAML, like compose does. */
async function effective(key: string, service = 'auth'): Promise<string | undefined> {
  const compose = load(await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')) as Compose
  const env = compose.services[service]?.environment
  const vars = envMap(await fsp.readFile(path.join(docker(), '.env'), 'utf8'))
  let raw: unknown
  if (Array.isArray(env)) {
    const item = env.find((e) => e.startsWith(`${key}=`))
    raw = item?.slice(key.length + 1)
  } else {
    raw = env?.[key]
  }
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
const docker = () => path.join(mocks.dir, 'acme', 'docker')

async function setup(compose: string, env: Record<string, string>) {
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), compose)
  const lines = Object.entries(env).map(([k, v]) => `${k}=${v}`)
  await fsp.writeFile(path.join(docker(), '.env'), ['POSTGRES_PASSWORD=keepme', ...lines].join('\n') + '\n')
  envVars = Object.entries(env).map(([key, value]) => ({ key, value }))
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-attack-r2-'))
  await fsp.mkdir(docker(), { recursive: true })
  await setup(STOCK, {})
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: 'acme', status: 'active', envVars: [...envVars] }))
  mocks.upsert.mockReset().mockImplementation(async (a: { create: { key: string; value: string } }) => {
    envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }]
  })
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
})

afterEach(async () => {
  await fsp.chmod(path.join(docker(), 'docker-compose.yml'), 0o644).catch(() => undefined)
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

describe('a save that reports success is what auth runs with', () => {
  it('an uncommented stock line the operator quoted ("${MFA_X}") does not swallow the panel setting', async () => {
    const quoted = STOCK.replace(/# (GOTRUE_MFA_[A-Z_]+): (\$\{MFA_[A-Z_]+\})/g, '$1: "$2"')
    await setup(quoted, { MFA_TOTP_ENROLL_ENABLED: 'true', MFA_TOTP_VERIFY_ENABLED: 'true', MFA_MAX_ENROLLED_FACTORS: '10' })

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false, maxEnrolledFactors: 3 })

    // Live (compose v2.40.3 in the panel image): the panel stored false/false/3, auth kept true/true/10.
    expect(r.ok).toBe(true)
    expect(await effective('GOTRUE_MFA_TOTP_ENROLL_ENABLED')).toBe('false')
    expect(await effective('GOTRUE_MFA_MAX_ENROLLED_FACTORS')).toBe('3')
  })

  it('a stock line the operator gave a default (${MFA_X:-true}) does not swallow the panel setting', async () => {
    const defaulted = STOCK.replace(
      '# GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}',
      'GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED:-true}'
    )
    await setup(defaulted, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    expect(r.ok).toBe(true)
    expect(await effective('GOTRUE_MFA_TOTP_ENROLL_ENABLED')).toBe('false')
  })

  it('a hard-coded value is either left alone with the save refused, or replaced: never "saved" and ignored', async () => {
    const hard = STOCK.replace(
      '# GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${MFA_MAX_ENROLLED_FACTORS}',
      'GOTRUE_MFA_MAX_ENROLLED_FACTORS: 5'
    )
    await setup(hard, {})

    const r = await saveMfa('p1', { maxEnrolledFactors: 3 })

    if (r.ok) {
      expect(await effective('GOTRUE_MFA_MAX_ENROLLED_FACTORS')).toBe('3')
    } else {
      expect(r.status).toBeGreaterThanOrEqual(400)
      expect(r.error).toMatch(/MAX_ENROLLED_FACTORS/)
      expect(await effective('GOTRUE_MFA_MAX_ENROLLED_FACTORS')).toBe('5')
      expect(mocks.recreate).not.toHaveBeenCalled()
    }
  })

  it('a list-form auth environment stays valid YAML and passes the panel variables through', async () => {
    // Inserting `KEY: value` lines into a `- KEY=value` sequence makes the file unparseable, and then
    // every compose command on the project fails (live: "yaml: line 137: did not find expected key").
    const list = STOCK.replace('      GOTRUE_API_HOST: 0.0.0.0\n', '      - GOTRUE_API_HOST=0.0.0.0\n')
    await setup(list, {})

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    const text = await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')
    expect(() => load(text)).not.toThrow()
    if (r.ok) expect(await effective('GOTRUE_MFA_TOTP_ENROLL_ENABLED')).toBe('false')
    else expect(text).toBe(list)
  })

  it('finds the auth service, not an `auth:` key under another service (depends_on)', () => {
    const dependent = STOCK.replace(
      'services:\n',
      'services:\n  studio:\n    depends_on:\n      auth:\n        condition: service_healthy\n    environment:\n      STUDIO_PORT: 3000\n'
    )

    const out = load(ensureAuthMfaEnv(dependent)) as Compose

    expect(Object.keys(out.services.studio.environment ?? {})).toEqual(['STUDIO_PORT'])
    expect(Object.keys(out.services.auth.environment ?? {})).toContain('GOTRUE_MFA_TOTP_ENROLL_ENABLED')
  })

  it('does not report success when the compose file could not be updated', async () => {
    // Only a missing compose is harmless; a write that fails (permissions, disk full) means the
    // auth service still drops the variables, so "saved" would be a lie.
    if (process.getuid?.() === 0) return // root ignores the file mode
    await fsp.chmod(path.join(docker(), 'docker-compose.yml'), 0o444)

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    expect(r.ok).toBe(false)
  })
})

describe('partial saves and values the panel cannot show', () => {
  it('a save leaves a setting it was not sent exactly as the operator set it', async () => {
    await setup(ensureAuthMfaEnv(STOCK), { GOTRUE_MFA_MAX_ENROLLED_FACTORS: '20' })

    const r = await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })

    expect(r.ok).toBe(true)
    expect(await effective('GOTRUE_MFA_MAX_ENROLLED_FACTORS')).toBe('20')
  })

  it('mfaView reports an in-range factor cap the way GoTrue parses it (a float), not as the default', () => {
    // GoTrue: MaxEnrolledFactors float64 via strconv.ParseFloat, so "3.0" runs as 3.
    expect(mfaView({ GOTRUE_MFA_MAX_ENROLLED_FACTORS: '3.0' }).maxEnrolledFactors).toBe(3)
    expect(mfaView({ MFA_MAX_ENROLLED_FACTORS: '4.0' }).maxEnrolledFactors).toBe(4)
  })
})
