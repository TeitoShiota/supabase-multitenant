import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 12): the steps around the atomic writes.
 *
 * Round 11 made each file write atomic. A save is still several steps (read .env and compose, write
 * compose, merge .env, write the records, recreate auth, or undo), and "complete or unchanged" must
 * hold across all of them:
 *
 * A. A read that fails is not a missing or empty file. `readOptional(...).catch(() => null)` turns
 *    EMFILE/EIO/EACCES on `.env` into "there was no .env", so the undo REMOVES the project's .env, and
 *    `mergeEnvFile` turns the same error into an empty file and replaces .env with only the managed
 *    keys (database password, JWT secret, keys gone) and the save returns 200 and recreates auth.
 *    A failed compose read makes the provider save skip adding its lines and return 200.
 * B. The record writes are separate upserts. When one fails after another landed, the files are put
 *    back but the earlier record stays, so the provider view (read from the records) and the env
 *    editor (which writes the records back into .env) show a setting auth does not run.
 * C. The undo writes back the .env it read at the start. A key rotation that landed in .env since then
 *    (`updateProjectEnvVars` is not serialised with these saves) is silently reverted. Round 9 fixed
 *    this for one MFA branch only; the provider undo and the MFA "untouched since my write" branch
 *    (the rotation landed between the first read and the merge) still do it.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  recreate: vi.fn(),
  up: vi.fn(),
  effective: vi.fn(),
  dir: '',
  /** Fail the read of a project file whose index (counted per file name) is in this set. */
  failReads: new Map<string, Set<number> | 'always'>(),
  reads: new Map<string, number>(),
  injected: 0,
  /** Records, as the database holds them. */
  store: new Map<string, string>(),
  upserts: 0,
  failUpsertAt: Infinity,
  onUpsert: null as null | (() => Promise<void>),
  onComposeRename: null as null | (() => Promise<void>),
}))

vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>()
  const readFile = (async (file: Parameters<typeof real.readFile>[0], opts?: unknown) => {
    const p = String(file)
    if (mocks.dir && p.startsWith(mocks.dir)) {
      const name = path.basename(p)
      const i = mocks.reads.get(name) ?? 0
      mocks.reads.set(name, i + 1)
      const rule = mocks.failReads.get(name)
      if (rule === 'always' || rule?.has(i)) {
        mocks.injected++
        throw Object.assign(new Error(`EMFILE: too many open files, open '${p}'`), {
          code: 'EMFILE',
          errno: -24,
          syscall: 'open',
        })
      }
    }
    return real.readFile(file, opts as never)
  }) as typeof real.readFile
  const rename = (async (from: Parameters<typeof real.rename>[0], to: Parameters<typeof real.rename>[1]) => {
    if (mocks.onComposeRename && String(to).endsWith('docker-compose.yml')) {
      const hook = mocks.onComposeRename
      mocks.onComposeRename = null
      await hook()
    }
    return real.rename(from, to)
  }) as typeof real.rename
  return { ...real, default: { ...real, readFile, rename }, readFile, rename }
})

type UpsertArgs = { where: { projectId_key: { key: string } }; update: { value: string } }
/** A Prisma-like lazy upsert: it runs when awaited, or inside $transaction. */
function upsert(args: UpsertArgs) {
  const apply = async (target: Map<string, string>) => {
    const n = mocks.upserts++
    if (mocks.onUpsert) {
      const hook = mocks.onUpsert
      mocks.onUpsert = null
      await hook()
    }
    if (n >= mocks.failUpsertAt) throw new Error('db connection lost')
    target.set(args.where.projectId_key.key, args.update.value)
  }
  return {
    __apply: apply,
    then(res: (v: unknown) => unknown, rej?: (e: unknown) => unknown) {
      return apply(mocks.store).then(res, rej)
    },
  }
}
async function transaction(arg: unknown) {
  const staging = new Map(mocks.store)
  if (Array.isArray(arg)) {
    for (const op of arg as Array<{ __apply: (m: Map<string, string>) => Promise<void> }>) await op.__apply(staging)
  } else {
    const tx = { projectEnvVar: { upsert: (a: UpsertArgs) => ({ then: (r: (v: unknown) => unknown, j?: (e: unknown) => unknown) => upsert(a).__apply(staging).then(r, j) }) } }
    await (arg as (t: unknown) => Promise<unknown>)(tx)
  }
  mocks.store = staging
}

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind },
    projectEnvVar: { upsert: (a: UpsertArgs) => upsert(a) },
    $transaction: (a: unknown) => transaction(a),
  },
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

import { readProviders, saveMfa, saveProvider } from '@/lib/auth-provider-settings'
import { ensureAuthProviderEnv } from '@/lib/auth-providers'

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
const ENV_LINES = [
  'POSTGRES_PASSWORD=keepme-db-password',
  'JWT_SECRET=keepme-jwt-secret-0123456789abcdef',
  ...Array.from({ length: 10 }, (_, i) => `SETTING_${i}=value-${i}`),
  'SERVICE_ROLE_KEY=keepme-service-role-key',
]
const ENV = ENV_LINES.join('\n') + '\n'
const RENDER = { [E]: 'true', [V]: 'true', [M]: '10', [PE]: 'false', [PV]: 'false' }
const ROTATED = 'JWT_SECRET=rotated-jwt-secret-fedcba9876543210'

const docker = () => path.join(mocks.dir, 'acme', 'docker')
const envPath = () => path.join(docker(), '.env')
const composePath = () => path.join(docker(), 'docker-compose.yml')
const snapshot = async () => ({
  compose: await fsp.readFile(composePath(), 'utf8').catch(() => null),
  env: await fsp.readFile(envPath(), 'utf8').catch(() => null),
})
type Outcome = { ok: boolean; status?: number; error?: string }
const settle = (p: Promise<unknown>): Promise<Outcome> =>
  p.then(
    (r) => r as Outcome,
    (e) => ({ ok: false, status: 500, error: e instanceof Error ? e.message : String(e) })
  )
/** A key rotation as `updateProjectEnvVars` does it: merge JWT_SECRET into .env (real fs, not the save's). */
const rotate = async () => {
  const text = await fsp.readFile(envPath(), 'utf8')
  await fsp.writeFile(envPath(), text.replace(/^JWT_SECRET=.*$/m, ROTATED), { mode: 0o600 })
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r12-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(composePath(), COMPOSE)
  await fsp.writeFile(envPath(), ENV, { mode: 0o600 })
  mocks.failReads = new Map()
  mocks.reads = new Map()
  mocks.injected = 0
  mocks.store = new Map([
    ['API_EXTERNAL_URL', 'https://api.example.test'],
    ['GOTRUE_EXTERNAL_GITHUB_ENABLED', 'false'],
  ])
  mocks.upserts = 0
  mocks.failUpsertAt = Infinity
  mocks.onUpsert = null
  mocks.onComposeRename = null
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.up.mockReset().mockResolvedValue(true)
  mocks.effective.mockReset().mockImplementation(async () => {
    const env = await fsp.readFile(envPath(), 'utf8').catch(() => '')
    const out: Record<string, string> = { ...RENDER }
    for (const l of env.split('\n')) {
      const m = /^(GOTRUE_MFA_[A-Z_]+)=(.*)$/.exec(l)
      if (m) out[m[1]] = m[2]
    }
    return out
  })
  mocks.projectFind.mockReset().mockImplementation(async () => ({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [...mocks.store].map(([key, value]) => ({ key, value })),
  }))
})
afterEach(async () => {
  const root = mocks.dir
  mocks.dir = ''
  await fsp.rm(root, { recursive: true, force: true }).catch(() => undefined)
})

/** .env keeps every line it had: no save may lose the project's secrets. */
async function expectEnvIntact(r: Outcome, label: string) {
  const after = await snapshot()
  expect(after.env, `${label}: .env was removed`).not.toBeNull()
  const lines = (after.env ?? '').split('\n')
  expect(ENV_LINES.filter((l) => !lines.includes(l)), `${label}: .env lost lines (result ${JSON.stringify(r)})`).toEqual([])
}

describe('round 12 class A: a failed read is not a missing or empty file', () => {
  const SAVES = [
    ['MFA', () => saveMfa('p1', { maxEnrolledFactors: 3 })],
    ['provider', () => saveProvider('p1', { provider: 'github', enabled: false })],
  ] as const

  for (const [name, save] of SAVES) {
    it(`${name} save: .env reads keep failing (EMFILE) -> .env keeps every line, and no 200`, async () => {
      mocks.failReads.set('.env', 'always')
      const r = await settle(save())
      expect(mocks.injected).toBeGreaterThan(0)
      await expectEnvIntact(r, name)
      expect(r.ok, 'a save that could not read .env reported success').toBe(false)
      expect(mocks.recreate).not.toHaveBeenCalled()
    })

    it(`${name} save: any single .env read fails once -> .env keeps every line, and an "unchanged" claim is true`, async () => {
      for (let k = 0; k < 6; k++) {
        await fsp.writeFile(composePath(), COMPOSE)
        await fsp.writeFile(envPath(), ENV, { mode: 0o600 })
        mocks.reads = new Map()
        mocks.failReads = new Map([['.env', new Set([k])]])
        mocks.recreate.mockClear()
        // Undo path for the MFA save: compose renders another cap after the write.
        if (name === 'MFA') mocks.effective.mockReset().mockResolvedValueOnce(RENDER).mockResolvedValue({ ...RENDER, [M]: '7' })
        const before = await snapshot()
        const r = await settle(save())
        await expectEnvIntact(r, `${name}, read #${k} fails`)
        if (/nothing was changed|put back/i.test(r.error ?? '')) {
          expect(await snapshot(), `${name}, read #${k} fails: says unchanged, is not`).toEqual(before)
        }
      }
    })
  }

  it('provider save: the compose read fails -> no 200 from a compose the lines were never added to', async () => {
    mocks.failReads.set('docker-compose.yml', new Set([0]))
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' }))
    expect(mocks.injected).toBeGreaterThan(0)
    const after = await snapshot()
    if (r.ok) expect(after.compose, '200, but auth was recreated from a compose without the provider lines').toBe(ensureAuthProviderEnv(COMPOSE))
    else expect(mocks.recreate).not.toHaveBeenCalled()
  })
})

describe('round 12 class B: the records are written all or nothing', () => {
  it('provider save: the third record write fails -> no record of this save remains, and the view shows what auth runs', async () => {
    const recordsBefore = new Map(mocks.store)
    mocks.failUpsertAt = 2
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' }))
    expect(r.ok).toBe(false)
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(new Map(mocks.store), 'a failed save left some of its records behind').toEqual(recordsBefore)
    const github = (await readProviders('p1'))?.find((p) => p.id === 'github')
    expect(github?.enabled, 'the panel shows GitHub on; auth runs it off').toBe(false)
  })

  it('MFA save: the second record write fails -> no record of this save remains', async () => {
    const recordsBefore = new Map(mocks.store)
    mocks.failUpsertAt = 1
    const r = await settle(saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: true, maxEnrolledFactors: 3 }))
    expect(r.ok).toBe(false)
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(new Map(mocks.store), 'a failed save left some of its records behind').toEqual(recordsBefore)
  })

  it('control: a provider save with a working database writes every record and recreates auth once', async () => {
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' }))
    expect(r).toMatchObject({ ok: true })
    expect(mocks.store.get('GOTRUE_EXTERNAL_GITHUB_ENABLED')).toBe('true')
    expect(mocks.store.get('GOTRUE_EXTERNAL_GITHUB_CLIENT_ID')).toBe('cid')
    expect(mocks.recreate).toHaveBeenCalledTimes(1)
  })
})

describe('round 12 class C: an undo never reverts a key rotation that landed meanwhile', () => {
  it('provider save: a rotation lands while the records are written, then the record write fails -> the rotation survives', async () => {
    mocks.onUpsert = rotate
    mocks.failUpsertAt = 0
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' }))
    expect(r.ok).toBe(false)
    const env = (await snapshot()).env ?? ''
    expect(env.split('\n'), 'the undo put the old JWT_SECRET back over the rotation').toContain(ROTATED)
    expect(env).not.toContain('GOTRUE_EXTERNAL_GITHUB_SECRET=test-secret')
  })

  it('MFA save: a rotation lands between the first .env read and the merge, then the post-check refuses -> the rotation survives', async () => {
    mocks.effective.mockReset().mockResolvedValueOnce(RENDER).mockResolvedValue({ ...RENDER, [M]: '7' })
    mocks.onComposeRename = rotate
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r).toMatchObject({ ok: false, status: 409 })
    const env = (await snapshot()).env ?? ''
    expect(env.split('\n'), 'the undo put the old JWT_SECRET back over the rotation').toContain(ROTATED)
    expect(env).not.toContain(`${M}=3`)
  })

  it('control: a rotation that lands before the save starts is kept by a refused MFA save', async () => {
    await rotate()
    mocks.effective.mockReset().mockResolvedValueOnce(RENDER).mockResolvedValue({ ...RENDER, [M]: '7' })
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r).toMatchObject({ ok: false, status: 409 })
    expect(((await snapshot()).env ?? '').split('\n')).toContain(ROTATED)
  })
})
