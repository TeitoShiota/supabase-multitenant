import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 16), against the round-15 fix.
 *
 * 1. The audit entry for a save that wrote but failed the recreate was tested on the platform MFA route
 *    only. The panel MFA route, the panel providers route and the platform providers route have their
 *    own copy of that branch, so each gets its own cell (and a refused save stays unaudited).
 * 2. The panel providers route's 500 answer no longer carries `error.message`.
 * 3. More whole-segment cells for the shared containment helper: `...`, `x..`, a trailing `/`, `//`
 *    and a root of `/`.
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
}))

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
vi.mock('@/lib/api-tokens', () => ({
  requirePlatformAccess: mocks.platformAccess,
  apiTokenErrorResponse: (e: { message?: string; status?: number }) =>
    Response.json({ error: e.message }, { status: e.status ?? 500 }),
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', () => ({ effectiveServiceEnv: async () => null }))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: async () => true,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

import { isInsideDir, isStrictlyInsideDir } from '@/lib/secret-file'

const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const docker = () => path.join(mocks.dir, 'acme', 'docker')
// What compose prints for a .env it cannot parse, wrapped like service-groups wraps it. Made-up value.
const LEAK_VALUE = 'r16-made-up-value-9f3c'
const composeFailure = () =>
  `docker compose up failed in docker: failed to read ${docker()}/.env: line 3: unterminated quoted value '${LEAK_VALUE}`

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r16-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), 'POSTGRES_PASSWORD=keepme\n')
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
const req = (url: string, body: unknown) =>
  new NextRequest(url, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) })
const MFA_BODY = { maxEnrolledFactors: 3 }
const PROVIDER_BODY = { provider: 'github', enabled: true, clientId: 'cid-r16', secret: 'sec-r16' }

async function failRecreate() {
  const { ServiceGroupError } = await import('@/lib/service-groups')
  mocks.recreate.mockRejectedValue(new ServiceGroupError(composeFailure()))
}

async function expectNoLeak(res: Response) {
  const text = await res.text()
  expect(text).not.toContain(LEAK_VALUE)
  expect(text).not.toContain(mocks.dir)
}

describe('round 16: every route audits a save that wrote but could not recreate auth', () => {
  it('panel MFA route: recreate fails -> 502, no compose text, one audit entry marked recreateFailed', async () => {
    await failRecreate()
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBe(502)
    await expectNoLeak(res)
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({
      action: 'project.auth_mfa_write',
      targetId: 'p1',
      metadata: { recreateFailed: true },
    })
  })

  it('panel providers route: recreate fails -> 502, no compose text, one audit entry without the secret', async () => {
    await failRecreate()
    const { POST } = await import('@/app/api/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBe(502)
    await expectNoLeak(res)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    const entry = mocks.recordAudit.mock.calls[0][0]
    expect(entry).toMatchObject({ action: 'project.auth_provider_write', metadata: { recreateFailed: true } })
    expect(JSON.stringify(entry)).not.toContain('sec-r16')
  })

  it('platform providers route: recreate fails -> 502, no compose text, one audit entry without the secret', async () => {
    await failRecreate()
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBe(502)
    await expectNoLeak(res)
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    expect(JSON.stringify(mocks.auditCreate.mock.calls[0][0])).not.toContain('sec-r16')
  })

  it('platform providers route: an audit write that fails after the 502 does not turn it into a 500', async () => {
    await failRecreate()
    mocks.auditCreate.mockRejectedValue(new Error('audit table gone'))
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBe(502)
  })

  it('control: refused saves (400) on the panel routes write nothing and are not audited', async () => {
    const mfa = await import('@/app/api/projects/[id]/auth/mfa/route')
    const prov = await import('@/app/api/projects/[id]/auth/providers/route')
    const before = await fsp.readFile(path.join(docker(), '.env'), 'utf8')
    expect((await mfa.POST(req('http://x/a', { maxEnrolledFactors: 0 }), ctx)).status).toBe(400)
    expect((await prov.POST(req('http://x/a', { provider: 'nope', enabled: true }), ctx)).status).toBe(400)
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toBe(before)
    expect(mocks.recordAudit).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('control: a working save on the panel routes is audited exactly once', async () => {
    const mfa = await import('@/app/api/projects/[id]/auth/mfa/route')
    expect((await mfa.POST(req('http://x/a', MFA_BODY), ctx)).status).toBe(200)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0].metadata).not.toHaveProperty('recreateFailed')
  })
})

describe('round 16: the panel providers route does not hand an internal error text to the caller', () => {
  it('an unexpected throw inside the save -> 500 with a fixed text', async () => {
    mocks.projectFind.mockRejectedValue(new Error(`connect failed for ${mocks.dir}/x: ${LEAK_VALUE}`))
    const { POST } = await import('@/app/api/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBe(500)
    await expectNoLeak(res)
  })

  it('the same on the panel MFA route', async () => {
    mocks.projectFind.mockRejectedValue(new Error(`connect failed for ${mocks.dir}/x: ${LEAK_VALUE}`))
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBe(500)
    await expectNoLeak(res)
  })
})

describe('round 16: more whole-segment cells for isInsideDir / isStrictlyInsideDir', () => {
  it.each([
    ['/a/b', '/a/b/...', true, true],
    ['/a/b', '/a/b/x..', true, true],
    ['/a/b', '/a/b/.', true, false],
    ['/a/b/', '/a/b/c', true, true],
    ['/a/b', '/a/b/', true, false],
    ['/a/b', '//a//b//c', true, true],
    ['/', '/a', true, true],
    ['/', '/', true, false],
    ['/a/b', '/a/b/c/../../bc', false, false],
    ['/a/b', '/a/b/c/../..', false, false],
  ])('root %s candidate %s -> inside %s, strictly %s', (root, candidate, inside, strict) => {
    expect(isInsideDir(root, candidate)).toBe(inside)
    expect(isStrictlyInsideDir(root, candidate)).toBe(strict)
  })
})
