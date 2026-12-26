import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Class sweep for round 18 (not a reviewer attack): every cell of
 *   route x {thrown before the first write, thrown after, returned after with undo ok,
 *            returned after with undo failed} x {MFA, provider} x {panel, platform}
 * plus the platform catch x {ApiTokenError, file error, db error} for GET and POST.
 *
 * One rule per cell: a save that left changed files is audited exactly once, one that left none is
 * not audited, no 5xx body carries a host path or a database message, and an ApiTokenError keeps
 * its own status and text. The fault fake is the one of `auth-mfa-attacks-r18.test.ts`.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectFindFirst: vi.fn(),
  upsert: vi.fn(),
  auditCreate: vi.fn(),
  recordAudit: vi.fn(),
  requirePerm: vi.fn(),
  recreate: vi.fn(),
  platformAccess: vi.fn(),
  dir: '',
  /** `.env` reads throw EMFILE: 'never' | 'always' | 'after-compose' (once the compose file was replaced). */
  envReads: 'never' as 'never' | 'always' | 'after-compose',
  composeRenames: 0,
  /** Renames onto docker-compose.yml with an index >= this one fail (0-based). */
  failComposeRenameFrom: Infinity,
  injected: 0,
}))

vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>()
  const readFile = (async (file: Parameters<typeof real.readFile>[0], opts?: unknown) => {
    const p = String(file)
    if (mocks.dir && p.startsWith(mocks.dir) && path.basename(p) === '.env') {
      if (mocks.envReads === 'always' || (mocks.envReads === 'after-compose' && mocks.composeRenames > 0)) {
        mocks.injected++
        throw Object.assign(new Error(`EMFILE: too many open files, open '${p}'`), { code: 'EMFILE', errno: -24, syscall: 'open', path: p })
      }
    }
    return real.readFile(file, opts as never)
  }) as typeof real.readFile
  const rename = (async (from: Parameters<typeof real.rename>[0], to: Parameters<typeof real.rename>[1]) => {
    const t = String(to)
    if (mocks.dir && t.startsWith(mocks.dir) && path.basename(t) === 'docker-compose.yml') {
      const index = mocks.composeRenames++
      if (index >= mocks.failComposeRenameFrom) {
        mocks.injected++
        throw Object.assign(new Error(`EIO: i/o error, rename '${String(from)}' -> '${t}'`), { code: 'EIO', errno: -5, syscall: 'rename' })
      }
    }
    return real.rename(from, to)
  }) as typeof real.rename
  return { ...real, default: { ...real, readFile, rename }, readFile, rename }
})

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind, findFirst: mocks.projectFindFirst },
    projectEnvVar: { upsert: mocks.upsert },
    auditLog: { create: mocks.auditCreate },
    $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}))
vi.mock('@/lib/access', () => ({
  requireProjectPermission: mocks.requirePerm,
  recordAudit: mocks.recordAudit,
}))
// Only the access check is replaced: the error mapping is the real `apiTokenErrorResponse`.
vi.mock('@/lib/api-tokens', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api-tokens')>()),
  requirePlatformAccess: mocks.platformAccess,
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', () => ({ effectiveServiceEnv: async () => null }))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: async () => true,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

const COMPOSE = `services:\n  db:\n    image: supabase/postgres\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const ENV = 'POSTGRES_PASSWORD=keepme\n'
const docker = () => path.join(mocks.dir, 'acme', 'docker')
const composeFile = () => fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-sweep-r18-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), ENV, { mode: 0o600 })
  mocks.envReads = 'never'
  mocks.composeRenames = 0
  mocks.failComposeRenameFrom = Infinity
  mocks.injected = 0
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.auditCreate.mockReset().mockResolvedValue(undefined)
  mocks.recordAudit.mockReset().mockResolvedValue(undefined)
  mocks.projectFind.mockReset().mockResolvedValue({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }],
  })
  mocks.projectFindFirst.mockReset().mockResolvedValue({ id: 'p1', slug: 'acme' })
  mocks.requirePerm.mockReset().mockResolvedValue({
    project: { id: 'p1', organizationId: 'o1' },
    session: { user: { id: 'u1', email: 'dev@example.test' } },
  })
  mocks.platformAccess.mockReset().mockResolvedValue({ userId: 'u1', kind: 'token', scope: 'admin' })
})
afterEach(() => fsp.rm(mocks.dir, { recursive: true, force: true }))

const ctx = { params: Promise.resolve({ id: 'p1' }) }
const post = (url: string, body: unknown) => new NextRequest(url, { method: 'POST', body: JSON.stringify(body) })
const get = (url: string) => new NextRequest(url, { method: 'GET' })
const MFA_BODY = { maxEnrolledFactors: 3 }
const PROVIDER_BODY = { provider: 'github', enabled: true, clientId: 'cid-r18', secret: 'sec-r18' }

/** A database error as Prisma words it: it names the server the panel talks to. */
const dbError = () => new Error(`Can't reach database server at \`${mocks.dir}/db-host-r18:5432\``)

async function expectNoErrorText(res: Response) {
  const text = await res.text()
  expect(res.status).toBeGreaterThanOrEqual(500)
  expect(text, 'the host path reached the caller').not.toContain(mocks.dir)
  expect(text).not.toMatch(/EMFILE|db-host-r18|Can't reach/)
}

type Surface = 'panel' | 'platform'
type Feature = 'MFA' | 'provider'

const routePath = (s: Surface, f: Feature) =>
  `@/app/api/${s === 'panel' ? 'projects' : 'platform/projects'}/[id]/auth/${f === 'MFA' ? 'mfa' : 'providers'}/route`
const url = (s: Surface, f: Feature) =>
  `http://x/api/${s === 'panel' ? 'projects/p1' : 'platform/projects/acme'}/auth/${f === 'MFA' ? 'mfa' : 'providers'}`
const body = (f: Feature) => (f === 'MFA' ? MFA_BODY : PROVIDER_BODY)
const audits = (s: Surface) => (s === 'panel' ? mocks.recordAudit : mocks.auditCreate)

const cells = (['panel', 'platform'] as const).flatMap((s) => (['MFA', 'provider'] as const).map((f) => [s, f] as const))

describe.each(cells)('class sweep, %s %s route: save x where it failed', (surface, feature) => {
  const run = async () => {
    const { POST } = await import(/* @vite-ignore */ routePath(surface, feature))
    return POST(post(url(surface, feature), body(feature)), ctx)
  }

  it('thrown before the first write: files as before, no audit, no error text', async () => {
    mocks.envReads = 'always'
    const res = await run()
    expect(mocks.injected, 'the fault fired').toBeGreaterThanOrEqual(1)
    expect(res.status).toBeGreaterThanOrEqual(400)
    expect(await res.text()).not.toMatch(/EMFILE/)
    expect(await composeFile()).toBe(COMPOSE)
    expect(audits(surface)).not.toHaveBeenCalled()
  })

  it('thrown after the first write (the recreate): 5xx and exactly one audit entry', async () => {
    mocks.recreate.mockRejectedValue(new Error(`docker failed at ${mocks.dir}`))
    const res = await run()
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await res.text()).not.toContain(mocks.dir)
    expect(await composeFile()).not.toBe(COMPOSE)
    expect(audits(surface)).toHaveBeenCalledTimes(1)
  })

  it('returned after the first write, undo ok: files as before, no audit', async () => {
    mocks.envReads = 'after-compose'
    const res = await run()
    expect(mocks.injected).toBeGreaterThanOrEqual(1)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).toBe(COMPOSE)
    expect(audits(surface)).not.toHaveBeenCalled()
  })

  it('returned after the first write, undo failed: files changed and exactly one audit entry', async () => {
    mocks.envReads = 'after-compose'
    mocks.failComposeRenameFrom = 1
    const res = await run()
    expect(mocks.injected, 'both faults fired').toBeGreaterThanOrEqual(2)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).not.toBe(COMPOSE)
    expect(audits(surface)).toHaveBeenCalledTimes(1)
    expect(JSON.stringify(audits(surface).mock.calls[0])).not.toContain('sec-r18')
  })
})

describe.each([['MFA'], ['provider']] as const)('class sweep, platform %s catch', (feature) => {
  const route = () => import(/* @vite-ignore */ routePath('platform', feature))
  const tokenError = async () => {
    const { ApiTokenError } = await import('@/lib/api-tokens')
    return new ApiTokenError('The token is not allowed here', 403)
  }

  it.each(['GET', 'POST'] as const)('%s: an ApiTokenError keeps its status and message', async (method) => {
    mocks.platformAccess.mockRejectedValue(await tokenError())
    const mod = await route()
    const res =
      method === 'GET' ? await mod.GET(get(url('platform', feature)), ctx) : await mod.POST(post(url('platform', feature), body(feature)), ctx)
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: 'The token is not allowed here' })
  })

  it.each(['GET', 'POST'] as const)('%s: a file error answers a fixed 5xx text', async (method) => {
    mocks.envReads = 'always'
    // The provider GET reads no project file (only the database), so there the same path-bearing
    // error comes from that read.
    if (feature === 'provider' && method === 'GET') {
      mocks.projectFind.mockRejectedValue(Object.assign(new Error(`EMFILE: too many open files, open '${mocks.dir}/x'`), { code: 'EMFILE' }))
      mocks.injected++
    }
    const mod = await route()
    const res =
      method === 'GET' ? await mod.GET(get(url('platform', feature)), ctx) : await mod.POST(post(url('platform', feature), body(feature)), ctx)
    expect(mocks.injected, 'the fault fired').toBeGreaterThanOrEqual(1)
    await expectNoErrorText(res)
  })

  it.each(['GET', 'POST'] as const)('%s: a database error answers a fixed 5xx text', async (method) => {
    mocks.projectFindFirst.mockRejectedValue(dbError())
    const mod = await route()
    const res =
      method === 'GET' ? await mod.GET(get(url('platform', feature)), ctx) : await mod.POST(post(url('platform', feature), body(feature)), ctx)
    await expectNoErrorText(res)
  })
})
