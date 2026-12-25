import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases for per-project MFA settings. They model what an operator or a hostile
 * caller will actually do: hand-edited compose files, values typed into the raw env editor, two
 * saves racing, a read-only platform token, a paused project.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectFindFirst: vi.fn(),
  upsert: vi.fn(),
  auditCreate: vi.fn(),
  recreate: vi.fn(),
  platformAccess: vi.fn(),
  dir: '',
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind, findFirst: mocks.projectFindFirst },
    projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
    auditLog: { create: mocks.auditCreate },
  },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/service-groups', () => ({ recreateServices: mocks.recreate, projectIsUp: async () => true, runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(), ServiceGroupError: class ServiceGroupError extends Error {} }))
vi.mock('@/lib/api-tokens', async (importOriginal) => ({
  // The real error class and mapping: the routes tell an ApiTokenError from any other error.
  ...(await importOriginal<typeof import('@/lib/api-tokens')>()),
  requirePlatformAccess: mocks.platformAccess,
}))

import { ApiTokenError } from '@/lib/api-tokens'
import { saveMfa } from '@/lib/auth-provider-settings'
import { ensureAuthMfaEnv, mfaView } from '@/lib/auth-providers'

/**
 * What `docker compose` hands the container for `key` in the auth service: `${A}`, `${A:-d}` and
 * nested `${A:-${B:-d}}` resolved against the project's `.env`. Enough of compose's rules to judge
 * the effective setting without a daemon (checked against compose v5.8.1 by the reviewer).
 */
function effective(compose: string, env: string, key: string): string | undefined {
  const vars = Object.fromEntries(
    env
      .split('\n')
      .map((l) => /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(l))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1], m[2]])
  )
  const auth = compose.split(/^ {2}auth:\s*$/m)[1]?.split(/^ {2}\S/m)[0] ?? ''
  const line = new RegExp(`^\\s+${key}:\\s*"?(.*?)"?\\s*$`, 'm').exec(auth)
  if (!line) return undefined
  let value = line[1]
  for (let i = 0; i < 5; i++) {
    value = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^${}]*))?\}/g, (_m, name: string, def?: string) =>
      vars[name] !== undefined && vars[name] !== '' ? vars[name] : (def ?? '')
    )
  }
  return value
}

// Shape of the upstream self-hosted template's auth block, with the MFA lines that ship commented.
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
const uncomment = (c: string) => c.replace(/# (GOTRUE_MFA_[A-Z_]+: \$\{MFA_[A-Z_]+\})/g, '$1')

let envVars: Array<{ key: string; value: string }>
const docker = () => path.join(mocks.dir, 'acme', 'docker')

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-attack-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), '.env'), 'POSTGRES_PASSWORD=keepme\n')
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), STOCK)
  envVars = []
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: 'acme', status: 'active', envVars: [...envVars] }))
  mocks.projectFindFirst.mockReset().mockResolvedValue({ id: 'p1', slug: 'acme' })
  mocks.upsert.mockReset().mockImplementation(async (a: { create: { key: string; value: string } }) => {
    envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }]
  })
  mocks.auditCreate.mockReset().mockResolvedValue({})
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.platformAccess.mockReset()
})

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

describe('ensureAuthMfaEnv only rewrites the lines the panel owns', () => {
  it('leaves other GOTRUE_MFA_* settings alone: "true" in a duration crashes GoTrue at boot', () => {
    // GoTrue v2.200.0 refuses to start with GOTRUE_MFA_CHALLENGE_EXPIRY_DURATION=true
    // ("converting 'true' to type float64"); same for FACTOR_EXPIRY_DURATION (time.Duration).
    const compose = STOCK.replace(
      '      GOTRUE_API_HOST: 0.0.0.0',
      [
        '      GOTRUE_API_HOST: 0.0.0.0',
        '      GOTRUE_MFA_CHALLENGE_EXPIRY_DURATION: ${MFA_CHALLENGE_EXPIRY_DURATION}',
        '      GOTRUE_MFA_FACTOR_EXPIRY_DURATION: ${MFA_FACTOR_EXPIRY_DURATION}',
        '      GOTRUE_MFA_WEB_AUTHN_ENROLL_ENABLED: ${MFA_WEB_AUTHN_ENROLL_ENABLED}',
      ].join('\n')
    )
    const out = ensureAuthMfaEnv(compose)
    expect(out).toContain('GOTRUE_MFA_CHALLENGE_EXPIRY_DURATION: ${MFA_CHALLENGE_EXPIRY_DURATION}')
    expect(out).toContain('GOTRUE_MFA_FACTOR_EXPIRY_DURATION: ${MFA_FACTOR_EXPIRY_DURATION}')
    expect(out).toContain('GOTRUE_MFA_WEB_AUTHN_ENROLL_ENABLED: ${MFA_WEB_AUTHN_ENROLL_ENABLED}')
    expect(out).not.toMatch(/EXPIRY_DURATION:-true/)
  })

  it('never edits a service other than auth', () => {
    const compose = STOCK.replace(
      '      PGRST_DB_SCHEMAS: public',
      '      PGRST_DB_SCHEMAS: public\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}'
    )
    const out = ensureAuthMfaEnv(compose)
    const rest = out.split(/^ {2}rest:\s*$/m)[1]
    expect(rest).toContain('GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}')
  })
})

describe('an operator who already configured MFA the documented way', () => {
  it('keeps phone MFA they switched on via MFA_PHONE_* (the panel says it never changes phone MFA)', async () => {
    await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), uncomment(STOCK))
    await fsp.writeFile(
      path.join(docker(), '.env'),
      'POSTGRES_PASSWORD=keepme\nMFA_PHONE_ENROLL_ENABLED=true\nMFA_PHONE_VERIFY_ENABLED=true\n'
    )
    const before = await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')
    const envFile = await fsp.readFile(path.join(docker(), '.env'), 'utf8')
    expect(effective(before, envFile, 'GOTRUE_MFA_PHONE_ENROLL_ENABLED')).toBe('true')

    const r = await saveMfa('p1', { maxEnrolledFactors: 4 })
    expect(r.ok).toBe(true)

    const after = await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')
    const envAfter = await fsp.readFile(path.join(docker(), '.env'), 'utf8')
    expect(effective(after, envAfter, 'GOTRUE_MFA_MAX_ENROLLED_FACTORS')).toBe('4')
    expect(effective(after, envAfter, 'GOTRUE_MFA_PHONE_ENROLL_ENABLED')).toBe('true')
    expect(effective(after, envAfter, 'GOTRUE_MFA_PHONE_VERIFY_ENABLED')).toBe('true')
  })
})

describe('mfaView reads values the way GoTrue does (strconv.ParseBool)', () => {
  it('a verify flag set to "0" in the env editor is off, so a later partial save cannot silently turn it on', () => {
    const view = mfaView({ GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'FALSE', GOTRUE_MFA_TOTP_VERIFY_ENABLED: '0' })
    expect(view.totpEnrollEnabled).toBe(false)
    expect(view.totpVerifyEnabled).toBe(false)
    expect(mfaView({ GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'f' }).totpEnrollEnabled).toBe(false)
  })

  it('reports phone MFA as on for every spelling GoTrue treats as true', () => {
    for (const v of ['1', 't', 'T', 'TRUE', 'True']) {
      expect(mfaView({ GOTRUE_MFA_PHONE_ENROLL_ENABLED: v }).phoneEnabled, v).toBe(true)
    }
  })
})

describe('races and hostile bodies', () => {
  it('judges a queued save against the state the previous save left, not the state it was sent in', async () => {
    const first = saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })
    const second = saveMfa('p1', { totpEnrollEnabled: true })
    expect((await first).ok).toBe(true)
    expect(await second).toMatchObject({ ok: false, status: 400 })
    expect(mfaView(Object.fromEntries(envVars.map((e) => [e.key, e.value])))).toMatchObject({
      totpEnrollEnabled: false,
      totpVerifyEnabled: false,
    })
  })

  it('refuses inherited-property names and a JSON __proto__ key without writing anything', async () => {
    for (const body of [{ constructor: true }, { toString: 1 }, { hasOwnProperty: false }, JSON.parse('{"__proto__":{"x":1}}')]) {
      expect(await saveMfa('p1', body), JSON.stringify(Object.keys(body))).toMatchObject({ ok: false, status: 400 })
    }
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })
})

describe('platform route /api/platform/projects/<id>/auth/mfa', () => {
  const ctx = (id = 'acme') => ({ params: Promise.resolve({ id }) })
  const post = (body: string) =>
    new NextRequest('http://x/api/platform/projects/acme/auth/mfa', { method: 'POST', body })

  it('a read-scope token can read but not write, and the refusal never reaches docker', async () => {
    const { GET, POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    mocks.platformAccess.mockImplementation(async (_req: unknown, required: string) => {
      if (required !== 'read') throw new ApiTokenError('scope "read"; "admin" is required', 403)
      return { userId: 'u1', kind: 'token', scope: 'read' }
    })
    expect((await GET(new NextRequest('http://x/'), ctx())).status).toBe(200)
    expect((await POST(post('{"maxEnrolledFactors":2}'), ctx())).status).toBe(403)
    expect(mocks.platformAccess.mock.calls.map((c) => c[1])).toEqual(['read', 'admin'])
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('an unknown project is a 404 and a docker failure after the write is a 502 without the shell output', async () => {
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    mocks.platformAccess.mockResolvedValue({ userId: 'u1', kind: 'token', scope: 'admin' })
    mocks.projectFindFirst.mockResolvedValueOnce(null)
    expect((await POST(post('{"maxEnrolledFactors":2}'), ctx('../other'))).status).toBe(404)

    mocks.recreate.mockRejectedValueOnce(new Error('Command failed: docker compose up -d auth JWT_SECRET=leak'))
    const res = await POST(post('{"maxEnrolledFactors":2}'), ctx())
    expect(res.status).toBe(502)
    expect(JSON.stringify(await res.json())).not.toMatch(/leak|Command failed/)
  })
})
