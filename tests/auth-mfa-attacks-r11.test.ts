import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 11): a project file write that fails part-way.
 *
 * `fs.writeFile` truncates the file and then writes it in place. On a full disk it fails with ENOSPC
 * after part of the new content is on disk: measured in the panel image (node, a tmpfs filled to
 * the last page), an 8481-byte compose rewrite left the first 8192 bytes and threw, and
 * `docker compose config` still parsed that prefix with every later key silently gone. A `.env`
 * cut the same way loses its tail: database password, JWT secret, keys.
 *
 * Both saves write docker-compose.yml and `.env` this way, and the MFA save's undo writes them the
 * same way again. So on a full disk a save can destroy the files it was meant to change, and then
 * report "nothing was changed" or "the files were put back".
 *
 * The fault model: from the Nth write into the project directory on, every write puts half of its
 * content on disk and throws ENOSPC (the disk stays full). Renames and removals still work. If the
 * fix writes some other way than `fs.writeFile` from `node:fs/promises`, extend the fake, not the
 * assertions; each test checks that the fault was really injected.
 *
 * What must hold whatever the implementation does:
 * - no file loses content it had: `.env` keeps every line it had, docker-compose.yml is either the
 *   old file or the intended new one, byte for byte, never a cut-off mix;
 * - auth is never recreated and no record is written from a save whose files did not land;
 * - an error that says "nothing was changed" or "put back" is true;
 * - no stray files are left in the project directory.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  up: vi.fn(),
  effective: vi.fn(),
  dir: '',
  /** Index of the first project-dir write that fails; Infinity = the disk never fills. */
  fullFrom: Infinity,
  writes: 0,
  injected: 0,
}))

vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>()
  const writeFile = (async (file: Parameters<typeof real.writeFile>[0], data: unknown, opts?: unknown) => {
    const p = String(file)
    if (mocks.dir && p.startsWith(mocks.dir)) {
      const index = mocks.writes++
      if (index >= mocks.fullFrom) {
        mocks.injected++
        const text = typeof data === 'string' ? data : Buffer.from(data as Uint8Array).toString('utf8')
        await real.writeFile(file, text.slice(0, Math.floor(text.length / 2)), opts as never)
        throw Object.assign(new Error('ENOSPC: no space left on device, write'), {
          code: 'ENOSPC',
          errno: -28,
          syscall: 'write',
        })
      }
    }
    return real.writeFile(file, data as never, opts as never)
  }) as typeof real.writeFile
  return { ...real, default: { ...real, writeFile }, writeFile }
})

vi.mock('@/lib/db', () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/compose-config')>()),
  effectiveServiceEnv: mocks.effective,
}))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: mocks.up,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'
import { ensureAuthMfaEnv, ensureAuthProviderEnv } from '@/lib/auth-providers'

const E = 'GOTRUE_MFA_TOTP_ENROLL_ENABLED'
const V = 'GOTRUE_MFA_TOTP_VERIFY_ENABLED'
const M = 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'
const PE = 'GOTRUE_MFA_PHONE_ENROLL_ENABLED'
const PV = 'GOTRUE_MFA_PHONE_VERIFY_ENABLED'

const COMPOSE = [
  'services:',
  '  db:',
  '    image: supabase/postgres',
  '  auth:',
  '    image: supabase/gotrue',
  '    environment:',
  '      GOTRUE_API_HOST: 0.0.0.0',
  '      GOTRUE_DB_DATABASE_URL: postgres://supabase_auth_admin:${POSTGRES_PASSWORD}@db:5432/postgres',
  '  rest:',
  '    image: postgrest/postgrest',
  '',
].join('\n')
// A realistic .env: the secrets sit at the top and the tail, so any cut loses some of them.
const ENV_LINES = [
  'POSTGRES_PASSWORD=keepme-db-password',
  'JWT_SECRET=keepme-jwt-secret-0123456789abcdef',
  ...Array.from({ length: 30 }, (_, i) => `SETTING_${i}=value-${i}-${'x'.repeat(20)}`),
  'SERVICE_ROLE_KEY=keepme-service-role-key',
  'VAULT_ENC_KEY=keepme-vault-key',
]
const ENV = ENV_LINES.join('\n') + '\n'
const RENDER = { [E]: 'true', [V]: 'true', [M]: '10', [PE]: 'false', [PV]: 'false' }

const docker = () => path.join(mocks.dir, 'acme', 'docker')
const snapshot = async () => ({
  compose: await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8'),
  env: await fsp.readFile(path.join(docker(), '.env'), 'utf8'),
  listing: (await fsp.readdir(docker())).sort(),
})
type Outcome = { ok: boolean; status?: number; error?: string }
const settle = (p: Promise<unknown>): Promise<Outcome> =>
  p.then(
    (r) => r as Outcome,
    (e) => ({ ok: false, status: 500, error: e instanceof Error ? e.message : String(e) })
  )

/** Invariants that hold for any correct handling of a failed write. */
async function expectNothingLost(before: Awaited<ReturnType<typeof snapshot>>, intendedCompose: string, r: Outcome) {
  const after = await snapshot()
  const envLines = after.env.split('\n')
  const lost = ENV_LINES.filter((l) => !envLines.includes(l))
  expect(lost, '.env lost lines it had').toEqual([])
  expect(
    after.compose === before.compose || after.compose === intendedCompose,
    'docker-compose.yml is neither the old file nor the intended one (cut off)'
  ).toBe(true)
  expect(after.listing, 'stray files left in the project directory').toEqual(before.listing)
  if (/nothing was changed|put back|restored/i.test(r.error ?? '')) {
    expect({ compose: after.compose, env: after.env }, 'the error says the files are as before, they are not').toEqual({
      compose: before.compose,
      env: before.env,
    })
  }
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r11-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), ENV, { mode: 0o600 })
  mocks.fullFrom = Infinity
  mocks.writes = 0
  mocks.injected = 0
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.up.mockReset().mockResolvedValue(true)
  mocks.effective.mockReset().mockImplementation(async () => {
    // What compose renders: the MFA keys the .env on disk sets, else the defaults.
    const env = await fsp.readFile(path.join(docker(), '.env'), 'utf8').catch(() => '')
    const out: Record<string, string> = { ...RENDER }
    for (const l of env.split('\n')) {
      const m = /^(GOTRUE_MFA_[A-Z_]+)=(.*)$/.exec(l)
      if (m) out[m[1]] = m[2]
    }
    return out
  })
  mocks.projectFind.mockReset().mockResolvedValue({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }],
  })
})
afterEach(async () => {
  mocks.dir = ''
  await fsp.rm(path.dirname(path.dirname(docker())), { recursive: true, force: true }).catch(() => undefined)
})

describe('round 11: a project file write fails part-way (disk full)', () => {
  it('MFA save: the docker-compose.yml write fails -> both files exactly as before, nothing recorded or recreated', async () => {
    const before = await snapshot()
    mocks.fullFrom = 0
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(mocks.injected).toBeGreaterThan(0)
    expect(r.ok).toBe(false)
    expect(r.status).toBeGreaterThanOrEqual(500)
    const after = await snapshot()
    expect({ compose: after.compose, env: after.env }).toEqual({ compose: before.compose, env: before.env })
    expect(after.listing).toEqual(before.listing)
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('MFA save: the .env write fails -> .env keeps every line, compose old or intended, nothing recorded or recreated', async () => {
    const before = await snapshot()
    mocks.fullFrom = 1
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(mocks.injected).toBeGreaterThan(0)
    expect(r.ok).toBe(false)
    await expectNothingLost(before, ensureAuthMfaEnv(COMPOSE), r)
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('MFA save: the undo after a post-check mismatch cannot write -> no file cut off, and no "nothing was changed" over changed files', async () => {
    const before = await snapshot()
    // Compose renders a different cap after the write than the one sent: the save is undone.
    mocks.effective.mockReset().mockResolvedValueOnce(RENDER).mockResolvedValue({ ...RENDER, [M]: '7' })
    mocks.fullFrom = 2
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(mocks.injected).toBeGreaterThan(0)
    expect(r.ok).toBe(false)
    await expectNothingLost(before, ensureAuthMfaEnv(COMPOSE), r)
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('MFA save: the undo after a failed record write cannot write -> no file cut off, and no "files were put back" over changed files', async () => {
    const before = await snapshot()
    mocks.upsert.mockRejectedValue(new Error('db down'))
    mocks.fullFrom = 2
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(mocks.injected).toBeGreaterThan(0)
    expect(r.ok).toBe(false)
    await expectNothingLost(before, ensureAuthMfaEnv(COMPOSE), r)
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('provider save: the .env write fails -> .env keeps every line, compose old or intended, auth not recreated', async () => {
    const before = await snapshot()
    mocks.fullFrom = 0
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: false }))
    expect(mocks.injected).toBeGreaterThan(0)
    expect(r.ok).toBe(false)
    await expectNothingLost(before, ensureAuthProviderEnv(COMPOSE), r)
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('provider save: the docker-compose.yml write fails -> no cut-off compose, and no 200 or recreate from a file that did not land', async () => {
    const before = await snapshot()
    // The .env write lands; the compose write after it hits the full disk.
    mocks.fullFrom = 1
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: false }))
    expect(mocks.injected).toBeGreaterThan(0)
    const after = await snapshot()
    const intended = ensureAuthProviderEnv(COMPOSE)
    expect(after.compose === before.compose || after.compose === intended, 'compose cut off').toBe(true)
    expect(ENV_LINES.filter((l) => !after.env.split('\n').includes(l))).toEqual([])
    expect(after.listing).toEqual(before.listing)
    if (after.compose !== intended) {
      expect(r.ok, 'a save whose compose write failed is reported as a success').toBe(false)
      expect(mocks.recreate).not.toHaveBeenCalled()
    }
  })

  for (const [name, save, intended] of [
    ['MFA', () => saveMfa('p1', { maxEnrolledFactors: 3 }), () => ensureAuthMfaEnv(COMPOSE)],
    ['provider', () => saveProvider('p1', { provider: 'github', enabled: false }), () => ensureAuthProviderEnv(COMPOSE)],
  ] as const) {
    it(`control: a ${name} save on a disk with room writes both files, keeps .env 0600 and leaves no extra files`, async () => {
      const before = await snapshot()
      const r = await settle(save())
      expect(r).toMatchObject({ ok: true })
      expect(mocks.injected).toBe(0)
      const after = await snapshot()
      expect(after.compose).toBe(intended())
      expect(ENV_LINES.filter((l) => !after.env.split('\n').includes(l))).toEqual([])
      expect(after.listing).toEqual(before.listing)
      expect((await fsp.stat(path.join(docker(), '.env'))).mode & 0o777).toBe(0o600)
      expect(mocks.recreate).toHaveBeenCalledTimes(1)
    })
  }
})
