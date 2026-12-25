import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 13): the path a save writes to, in its lexical AND resolved form.
 *
 * Round 12 made "only ENOENT means absent". But a symlinked `.env` (or `docker-compose.yml`) whose
 * target is missing also reads as ENOENT, and the save then treats the project as having no `.env`:
 * `mergeEnvFile` starts from '', `writeFileAtomic` cannot resolve the link and renames a new file
 * OVER the link. The project's `.env` is now only this save's keys (database password, JWT secret,
 * API keys gone), the link to the real file is lost for good, the save returns 200 and auth is
 * recreated from it. Live, `docker compose config` on a dangling `.env` renders every variable
 * blank with rc 0, so compose does not stop this either.
 *
 * The other direction: a link that resolves OUTSIDE the project's docker dir (a `..` climb into
 * another project) is written through, so one project's save edits another tenant's files.
 *
 * Expected: a dangling or looping link is "unresolved" and refuses the save before any write; a
 * file whose realpath leaves the project's (realpath) docker dir refuses too; links that stay inside
 * the project, and a symlinked projects root, still save.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  recreate: vi.fn(),
  up: vi.fn(),
  effective: vi.fn(),
  dir: '',
  base: '',
  store: new Map<string, string>(),
}))

type UpsertArgs = { where: { projectId_key: { key: string } }; update: { value: string } }
function upsert(args: UpsertArgs) {
  const apply = async (target: Map<string, string>) => {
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
  for (const op of arg as Array<{ __apply: (m: Map<string, string>) => Promise<void> }>) await op.__apply(staging)
  mocks.store = staging
}

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind },
    projectEnvVar: { upsert: (a: UpsertArgs) => upsert(a) },
    $transaction: (a: unknown) => transaction(a),
  },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.base }))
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
  '  rest:',
  '    image: postgrest/postgrest',
  '',
].join('\n')
const ENV = ['POSTGRES_PASSWORD=keepme-db-password', 'JWT_SECRET=keepme-jwt-secret', 'SERVICE_ROLE_KEY=keepme-srk', ''].join('\n')
const OTHER_ENV = ['POSTGRES_PASSWORD=other-tenant-db-password', 'JWT_SECRET=other-tenant-jwt', ''].join('\n')
const RENDER = { [E]: 'true', [V]: 'true', [M]: '10', [PE]: 'false', [PV]: 'false' }

const projects = () => path.join(mocks.dir, 'projects')
const docker = () => path.join(mocks.base, 'acme', 'docker')
const envPath = () => path.join(docker(), '.env')
const otherDocker = () => path.join(projects(), 'other', 'docker')

type Outcome = { ok: boolean; status?: number; error?: string }
const settle = (p: Promise<unknown>): Promise<Outcome> =>
  p.then(
    (r) => r as Outcome,
    (e) => ({ ok: false, status: 500, error: e instanceof Error ? e.message : String(e) })
  )

const SAVES = [
  ['MFA', () => saveMfa('p1', { maxEnrolledFactors: 3 })],
  ['provider', () => saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' })],
] as const

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r13-'))
  mocks.base = projects()
  await fsp.mkdir(path.join(projects(), 'acme', 'docker'), { recursive: true })
  await fsp.writeFile(path.join(projects(), 'acme', 'docker', 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(projects(), 'acme', 'docker', '.env'), ENV, { mode: 0o600 })
  await fsp.mkdir(otherDocker(), { recursive: true })
  await fsp.writeFile(path.join(otherDocker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(otherDocker(), '.env'), OTHER_ENV, { mode: 0o600 })
  mocks.store = new Map([
    ['API_EXTERNAL_URL', 'https://api.example.test'],
    ['GOTRUE_EXTERNAL_GITHUB_ENABLED', 'false'],
  ])
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.up.mockReset().mockResolvedValue(true)
  // What compose renders: the defaults, plus any GOTRUE_MFA_* line of the .env compose reads (it
  // follows the link; a dangling one reads as nothing, as live compose does).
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

/** Replace `<docker>/<name>` with a symlink to `target` (the link text as given). */
async function linkAt(name: string, target: string) {
  const at = path.join(projects(), 'acme', 'docker', name)
  await fsp.rm(at, { force: true })
  await fsp.symlink(target, at)
  return at
}

async function expectRefusedAndUntouched(r: Outcome, link: string, linkText: string, label: string) {
  expect(r.ok, `${label}: a save through an unresolvable/escaping link returned ${JSON.stringify(r)}`).toBe(false)
  expect(r.status ?? 0).toBeGreaterThanOrEqual(400)
  const st = await fsp.lstat(link)
  expect(st.isSymbolicLink(), `${label}: the link was replaced by a regular file`).toBe(true)
  expect(await fsp.readlink(link)).toBe(linkText)
  expect(mocks.recreate, `${label}: auth was recreated`).not.toHaveBeenCalled()
  expect(mocks.store.get('GOTRUE_EXTERNAL_GITHUB_ENABLED')).toBe('false')
  expect(mocks.store.has(M)).toBe(false)
}

describe('round 13: a dangling or looping link is unresolved, not absent', () => {
  for (const [name, save] of SAVES) {
    it(`${name} save: .env is a dangling link (leaf target missing) -> refused, link kept, nothing created`, async () => {
      const outside = path.join(mocks.dir, 'secrets-mount')
      await fsp.mkdir(outside)
      const text = path.join(outside, 'acme.env')
      const link = await linkAt('.env', text)
      const r = await settle(save())
      await expectRefusedAndUntouched(r, link, text, `${name} dangling leaf`)
      expect(await fsp.readFile(text, 'utf8').catch(() => null), 'the save created the link target').toBeNull()
    })

    it(`${name} save: .env -> secrets/.env where secrets/ is itself a dangling link (intermediate) -> refused, link kept`, async () => {
      await fsp.symlink(path.join(mocks.dir, 'unmounted-disk'), path.join(projects(), 'acme', 'docker', 'secrets'))
      const link = await linkAt('.env', 'secrets/.env')
      const r = await settle(save())
      await expectRefusedAndUntouched(r, link, 'secrets/.env', `${name} dangling intermediate`)
    })

    it(`${name} save: .env is a relative dangling link climbing out with .. -> refused, link kept`, async () => {
      const link = await linkAt('.env', '../../../gone/.env')
      const r = await settle(save())
      await expectRefusedAndUntouched(r, link, '../../../gone/.env', `${name} dangling ..`)
    })

    it(`${name} save: docker-compose.yml is a dangling link -> refused, link kept, .env untouched`, async () => {
      // Live: compose answers "no configuration file provided" for a dangling compose file.
      mocks.effective.mockResolvedValue(null)
      const text = path.join(mocks.dir, 'unmounted', 'docker-compose.yml')
      const link = await linkAt('docker-compose.yml', text)
      const r = await settle(save())
      await expectRefusedAndUntouched(r, link, text, `${name} dangling compose`)
      expect(await fsp.readFile(envPath(), 'utf8'), `${name}: .env changed although the save was refused`).toBe(ENV)
    })

    it(`control: ${name} save: .env is a link that loops -> refused, link kept`, async () => {
      const link = await linkAt('.env', '.env')
      const r = await settle(save())
      await expectRefusedAndUntouched(r, link, '.env', `${name} loop`)
    })
  }
})

describe('round 13: a file whose realpath leaves the project is not written through', () => {
  for (const [name, save] of SAVES) {
    it(`${name} save: .env -> ../../other/docker/.env (another tenant) -> refused, the other tenant's .env unchanged`, async () => {
      const text = '../../other/docker/.env'
      const link = await linkAt('.env', text)
      const r = await settle(save())
      expect(await fsp.readFile(path.join(otherDocker(), '.env'), 'utf8'), `${name}: another tenant's .env was edited`).toBe(OTHER_ENV)
      await expectRefusedAndUntouched(r, link, text, `${name} .. into another tenant`)
    })
  }

  it("MFA save: docker-compose.yml -> ../../other/docker/docker-compose.yml -> refused, the other tenant's compose unchanged", async () => {
    const text = '../../other/docker/docker-compose.yml'
    const link = await linkAt('docker-compose.yml', text)
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(await fsp.readFile(path.join(otherDocker(), 'docker-compose.yml'), 'utf8'), "another tenant's compose was edited").toBe(COMPOSE)
    await expectRefusedAndUntouched(r, link, text, 'MFA compose .. into another tenant')
  })
})

describe('round 13 controls: links that stay inside the project still save', () => {
  it('MFA save with a symlinked projects root -> 200, written in the real dir, auth recreated once', async () => {
    const alias = path.join(mocks.dir, 'projects-alias')
    await fsp.symlink(projects(), alias)
    mocks.base = alias
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r).toMatchObject({ ok: true })
    expect(await fsp.readFile(path.join(projects(), 'acme', 'docker', '.env'), 'utf8')).toContain(`${M}=3`)
    expect(mocks.recreate).toHaveBeenCalledTimes(1)
  })

  it('provider save: .env -> .env.store inside the docker dir (leaf link) -> 200, link kept, target updated', async () => {
    const store = path.join(projects(), 'acme', 'docker', '.env.store')
    await fsp.writeFile(store, ENV, { mode: 0o600 })
    const link = await linkAt('.env', '.env.store')
    const r = await settle(saveProvider('p1', { provider: 'github', enabled: true, clientId: 'cid', secret: 'test-secret' }))
    expect(r).toMatchObject({ ok: true })
    expect((await fsp.lstat(link)).isSymbolicLink()).toBe(true)
    const text = await fsp.readFile(store, 'utf8')
    expect(text).toContain('POSTGRES_PASSWORD=keepme-db-password')
    expect(text).toContain('GOTRUE_EXTERNAL_GITHUB_ENABLED=true')
  })

  it('MFA save: the docker dir is a link to a sibling dir of the same project (intermediate) -> 200', async () => {
    const realDocker = path.join(projects(), 'acme', 'docker-real')
    await fsp.rename(path.join(projects(), 'acme', 'docker'), realDocker)
    await fsp.symlink('docker-real', path.join(projects(), 'acme', 'docker'))
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r).toMatchObject({ ok: true })
    expect(await fsp.readFile(path.join(realDocker, '.env'), 'utf8')).toContain('POSTGRES_PASSWORD=keepme-db-password')
    expect(await fsp.readFile(path.join(realDocker, '.env'), 'utf8')).toContain(`${M}=3`)
  })
})
