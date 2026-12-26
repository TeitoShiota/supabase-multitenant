import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 18), the two cells of the round-17 class that are still open.
 *
 * Round 17's rule: whether a save wrote is a fact the save records at its first write, and a save
 * that left changed files is reported and audited whatever went wrong after that; no thrown error
 * text reaches a caller on these routes.
 *
 * 1. A failure the save RETURNS (not throws) after the first write, whose undo also fails, leaves
 *    changed files on disk ("may now differ from before") with no `written` and no audit entry.
 * 2. The platform routes still end in `apiTokenErrorResponse(error)` for any error outside the save
 *    call: the platform MFA GET (new in this card, `readMfa` reads the project files) and the
 *    `resolve()` lookup on all platform handlers. That helper returns `error.message` for any error,
 *    so a file error's host path, or a database error's text, goes to the caller. An `ApiTokenError`
 *    (401/403) must keep its own message: that is the control.
 *
 * The fault model: `node:fs/promises` is wrapped. `readFile` of the project's `.env` can throw
 * EMFILE (with the full path in the message, as Node writes it), from the start or only after the
 * compose file was replaced. `rename` onto docker-compose.yml can fail from the Nth time on (the
 * undo's own atomic write). If the fix reads or writes some other way, extend the fake, not the
 * assertions; each test checks that its fault really fired.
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
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r18-'))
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

describe('round 18: a returned failure after the first write whose undo failed is reported and audited', () => {
  it('panel MFA route: compose replaced, .env merge fails, compose undo fails -> one audit entry for the write', async () => {
    mocks.envReads = 'after-compose'
    mocks.failComposeRenameFrom = 1
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(post('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(mocks.injected, 'both faults fired').toBeGreaterThanOrEqual(2)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile(), 'precondition: the save left a changed compose file').not.toBe(COMPOSE)
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({ action: 'project.auth_mfa_write', targetId: 'p1' })
  })

  it('platform MFA route: the same -> one audit entry for the write', async () => {
    mocks.envReads = 'after-compose'
    mocks.failComposeRenameFrom = 1
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await POST(post('http://x/api/platform/projects/acme/auth/mfa', MFA_BODY), ctx)
    expect(mocks.injected).toBeGreaterThanOrEqual(2)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).not.toBe(COMPOSE)
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    expect(mocks.auditCreate.mock.calls[0][0].data).toMatchObject({ action: 'project.auth_mfa_write', targetId: 'p1' })
  })

  it('panel providers route: the same -> one audit entry for the write, without the secret', async () => {
    mocks.envReads = 'after-compose'
    mocks.failComposeRenameFrom = 1
    const { POST } = await import('@/app/api/projects/[id]/auth/providers/route')
    const res = await POST(post('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)
    expect(mocks.injected).toBeGreaterThanOrEqual(2)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).not.toBe(COMPOSE)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({ action: 'project.auth_provider_write', targetId: 'p1' })
    expect(JSON.stringify(mocks.recordAudit.mock.calls[0][0])).not.toContain('sec-r18')
  })

  it('platform providers route: the same -> one audit entry for the write, without the secret', async () => {
    mocks.envReads = 'after-compose'
    mocks.failComposeRenameFrom = 1
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(post('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(mocks.injected).toBeGreaterThanOrEqual(2)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).not.toBe(COMPOSE)
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    expect(mocks.auditCreate.mock.calls[0][0].data).toMatchObject({ action: 'project.auth_provider_write', targetId: 'p1' })
    expect(JSON.stringify(mocks.auditCreate.mock.calls[0][0])).not.toContain('sec-r18')
  })

  it('control: .env merge fails and the undo works -> files as before, no audit entry', async () => {
    mocks.envReads = 'after-compose'
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(post('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(mocks.injected).toBeGreaterThanOrEqual(1)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await composeFile()).toBe(COMPOSE)
    expect(mocks.recordAudit).not.toHaveBeenCalled()
  })
})

describe('round 18: the first write is the .env merge (compose already has the lines)', () => {
  // A second save finds compose already carrying the managed lines, so no compose write happens and
  // the .env merge is the first write. A recreate that then throws must still give `written` + audit.
  it('MFA: second save, recreate throws -> 5xx and one audit entry for the write', async () => {
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    expect((await POST(post('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)).status).toBe(200)
    const composeAfterFirst = await composeFile()
    mocks.recordAudit.mockClear()
    mocks.recreate.mockReset().mockRejectedValue(new Error('unexpected'))
    const res = await POST(post('http://x/api/projects/p1/auth/mfa', { maxEnrolledFactors: 4 }), ctx)
    expect(await composeFile(), 'precondition: compose needed no change').toBe(composeAfterFirst)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({ action: 'project.auth_mfa_write', metadata: { recreateFailed: true } })
  })

  it('provider: second save, recreate throws -> 5xx and one audit entry for the write', async () => {
    const { POST } = await import('@/app/api/projects/[id]/auth/providers/route')
    expect((await POST(post('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)).status).toBe(200)
    const composeAfterFirst = await composeFile()
    mocks.recordAudit.mockClear()
    mocks.recreate.mockReset().mockRejectedValue(new Error('unexpected'))
    const res = await POST(post('http://x/api/projects/p1/auth/providers', { ...PROVIDER_BODY, enabled: false }), ctx)
    expect(await composeFile(), 'precondition: compose needed no change').toBe(composeAfterFirst)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({ action: 'project.auth_provider_write', metadata: { recreateFailed: true } })
  })
})

describe('round 18: no thrown error text reaches a platform caller', () => {
  it('platform MFA GET: a .env read error does not hand the host path to the caller', async () => {
    mocks.envReads = 'always'
    const { GET } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await GET(get('http://x/api/platform/projects/acme/auth/mfa'), ctx)
    expect(mocks.injected).toBeGreaterThanOrEqual(1)
    await expectNoErrorText(res)
  })

  it('platform MFA POST: a database error in the project lookup is not handed to the caller', async () => {
    mocks.projectFindFirst.mockRejectedValue(dbError())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    await expectNoErrorText(await POST(post('http://x/api/platform/projects/acme/auth/mfa', MFA_BODY), ctx))
  })

  it('platform MFA GET: a database error in the project lookup is not handed to the caller', async () => {
    mocks.projectFindFirst.mockRejectedValue(dbError())
    const { GET } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    await expectNoErrorText(await GET(get('http://x/api/platform/projects/acme/auth/mfa'), ctx))
  })

  it('platform providers POST: a database error in the project lookup is not handed to the caller', async () => {
    mocks.projectFindFirst.mockRejectedValue(dbError())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    await expectNoErrorText(await POST(post('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx))
  })

  it('platform providers GET: a database error in the project lookup is not handed to the caller', async () => {
    mocks.projectFindFirst.mockRejectedValue(dbError())
    const { GET } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    await expectNoErrorText(await GET(get('http://x/api/platform/projects/acme/auth/providers'), ctx))
  })

  it('control: a refused token keeps its own status and message', async () => {
    const { ApiTokenError } = await import('@/lib/api-tokens')
    mocks.platformAccess.mockRejectedValue(new ApiTokenError('This token lacks the admin scope', 403))
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await POST(post('http://x/api/platform/projects/acme/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: 'This token lacks the admin scope' })
  })

  it('control: the panel MFA GET already answers a fixed text on a .env read error', async () => {
    mocks.envReads = 'always'
    const { GET } = await import('@/app/api/projects/[id]/auth/mfa/route')
    await expectNoErrorText(await GET(get('http://x/api/projects/p1/auth/mfa'), ctx))
  })
})
