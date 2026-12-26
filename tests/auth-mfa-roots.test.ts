import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (roots): the ROOTS a project file is judged against, lexical AND resolved.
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
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r14-'))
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

/** Replace `<projects>/<rel>` with a symlink whose text is `target`. */
async function linkDir(rel: string, target: string) {
  const at = path.join(projects(), rel)
  await fsp.rm(at, { recursive: true, force: true })
  await fsp.symlink(target, at)
  return at
}

async function expectOtherUntouched(label: string) {
  expect(await fsp.readFile(path.join(otherDocker(), '.env'), 'utf8'), `${label}: another tenant's .env was edited`).toBe(OTHER_ENV)
  expect(await fsp.readFile(path.join(otherDocker(), 'docker-compose.yml'), 'utf8'), `${label}: another tenant's compose was edited`).toBe(COMPOSE)
}

function expectRefused(r: Outcome, label: string) {
  expect(r.ok, `${label}: returned ${JSON.stringify(r)}`).toBe(false)
  expect(r.status ?? 0).toBeGreaterThanOrEqual(400)
  expect(mocks.recreate, `${label}: auth was recreated`).not.toHaveBeenCalled()
  expect(mocks.store.get('GOTRUE_EXTERNAL_GITHUB_ENABLED')).toBe('false')
  expect(mocks.store.has(M)).toBe(false)
}


describe('roots: builder sweep of the project dir and the two managed files', () => {
  for (const [name, save] of SAVES) {
    it(`${name} save: the slug dir acme is a link to the projects root itself ('.') -> refused`, async () => {
      await linkDir('acme', '.')
      const r = await settle(save())
      expectRefused(r, 'acme -> .')
      await expectOtherUntouched('acme -> .')
    })
    it(`${name} save: the slug dir acme is a link above the projects root ('..') -> refused`, async () => {
      await linkDir('acme', '..')
      const r = await settle(save())
      expectRefused(r, 'acme -> ..')
    })
    it(`${name} save: acme/docker is a link to the sibling dir inside the slug dir -> saved, link kept`, async () => {
      const real = path.join(projects(), 'acme', 'real-docker')
      await fsp.rename(docker(), real)
      await fsp.symlink('real-docker', docker())
      const r = await settle(save())
      expect(r.ok, JSON.stringify(r)).toBe(true)
      expect((await fsp.lstat(docker())).isSymbolicLink()).toBe(true)
    })
    it(`${name} save: .env and docker-compose.yml are one inode (hard link) -> refused, nothing written`, async () => {
      const env = path.join(docker(), '.env')
      const compose = path.join(docker(), 'docker-compose.yml')
      await fsp.rm(env, { force: true })
      await fsp.link(compose, env)
      const r = await settle(save())
      expectRefused(r, 'hard link')
      expect(await fsp.readFile(compose, 'utf8')).toBe(COMPOSE)
    })
  }
})
