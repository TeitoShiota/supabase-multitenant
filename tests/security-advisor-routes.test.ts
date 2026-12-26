import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiTokenError } from '../src/lib/api-tokens'
import { AdvisorUnavailableError } from '../src/lib/security-advisor'
import { ORG_PERMISSIONS, permissionsForRole } from '../src/lib/authz'

/**
 * Security Advisor routes: who may call them, what they answer when the database cannot be read,
 * and that nothing from Docker or psql reaches the response.
 */
const mocks = vi.hoisted(() => ({
  requireProjectPermission: vi.fn(),
  requirePlatformAccess: vi.fn(),
  runSecurityAdvisor: vi.fn(),
  findFirst: vi.fn(),
}))

vi.mock('@/lib/access', () => ({ requireProjectPermission: mocks.requireProjectPermission }))
vi.mock('@/lib/api-tokens', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/api-tokens')>()),
  requirePlatformAccess: mocks.requirePlatformAccess,
}))
vi.mock('@/lib/db', () => ({ prisma: { project: { findFirst: mocks.findFirst } } }))
vi.mock('@/lib/security-advisor', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/security-advisor')>()),
  runSecurityAdvisor: mocks.runSecurityAdvisor,
}))

import { GET as projectGet } from '../src/app/api/projects/[id]/security-advisor/route'
import { GET as platformGet } from '../src/app/api/platform/projects/[id]/security-advisor/route'

const report = {
  checkedAt: '2026-01-01T00:00:00.000Z',
  summary: { tables: 1, error: 1, warn: 0, info: 0 },
  findings: [{ level: 'error', rule: 'rls_disabled', table: 'notes', policy: null, message: 'm', remediation: 'r' }],
  truncated: false,
}
const req = (url = 'http://panel.test/x') => new Request(url) as never
const ctx = (id = 'p1') => ({ params: Promise.resolve({ id }) })

beforeEach(() => {
  vi.clearAllMocks()
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  mocks.requireProjectPermission.mockResolvedValue({ project: { slug: 'proj-a' }, session: { user: { id: 'u1' } } })
  mocks.requirePlatformAccess.mockResolvedValue({ userId: 'u1' })
  mocks.findFirst.mockResolvedValue({ id: 'p1', slug: 'proj-a' })
  mocks.runSecurityAdvisor.mockResolvedValue(report)
})

describe('GET /api/projects/[id]/security-advisor', () => {
  it('asks for db:inspect and lints the project the guard returned, not the id from the URL', async () => {
    const res = await projectGet(req(), ctx('p1'))
    expect(res.status).toBe(200)
    expect(mocks.requireProjectPermission).toHaveBeenCalledWith(expect.anything(), 'p1', 'db:inspect')
    expect(mocks.runSecurityAdvisor).toHaveBeenCalledWith('proj-a')
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect((await res.json()).report).toEqual(report)
  })

  it('returns the guard refusal untouched and never reaches the database', async () => {
    mocks.requireProjectPermission.mockResolvedValue({ response: Response.json({ error: 'Forbidden' }, { status: 403 }) })
    const res = await projectGet(req(), ctx())
    expect(res.status).toBe(403)
    expect(mocks.runSecurityAdvisor).not.toHaveBeenCalled()
  })

  it.each([401, 403, 404])('keeps the guard status %i', async (status) => {
    mocks.requireProjectPermission.mockResolvedValue({ response: Response.json({ error: 'x' }, { status }) })
    expect((await projectGet(req(), ctx())).status).toBe(status)
  })

  it('503 with no docker text when the database is not reachable', async () => {
    mocks.runSecurityAdvisor.mockRejectedValue(new AdvisorUnavailableError())
    const res = await projectGet(req(), ctx())
    expect(res.status).toBe(503)
    const text = JSON.stringify(await res.json())
    expect(text).not.toMatch(/docker|container|psql|proj-a/i)
  })

  it('500 with a fixed message for anything else, and no stack or detail', async () => {
    mocks.runSecurityAdvisor.mockRejectedValue(new Error('boom /srv/secret/path password=hunter2'))
    const res = await projectGet(req(), ctx())
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Internal server error' })
  })

  it('500 when the guard itself throws', async () => {
    mocks.requireProjectPermission.mockRejectedValue(new Error('db down'))
    const res = await projectGet(req(), ctx())
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Internal server error' })
  })

  it('ignores query strings: nothing the caller sends reaches the advisor', async () => {
    await projectGet(req('http://panel.test/x?slug=other&sql=drop'), ctx())
    expect(mocks.runSecurityAdvisor).toHaveBeenCalledWith('proj-a')
    expect(mocks.runSecurityAdvisor.mock.calls[0]).toHaveLength(1)
  })
})

describe('GET /api/platform/projects/[id]/security-advisor', () => {
  it('needs the admin scope', async () => {
    await platformGet(req(), ctx('proj-a'))
    expect(mocks.requirePlatformAccess).toHaveBeenCalledWith(expect.anything(), 'admin')
  })

  it('a token or session that is refused never looks up the project', async () => {
    mocks.requirePlatformAccess.mockRejectedValue(new ApiTokenError('Forbidden', 403))
    const res = await platformGet(req(), ctx())
    expect(res.status).toBe(403)
    expect(mocks.findFirst).not.toHaveBeenCalled()
    expect(mocks.runSecurityAdvisor).not.toHaveBeenCalled()
  })

  it('accepts the slug or the id, and lints the stored slug', async () => {
    const res = await platformGet(req(), ctx('p1'))
    expect(res.status).toBe(200)
    expect(mocks.findFirst).toHaveBeenCalledWith({ where: { OR: [{ slug: 'p1' }, { id: 'p1' }] } })
    expect(mocks.runSecurityAdvisor).toHaveBeenCalledWith('proj-a')
  })

  it('404 for an unknown project, without running anything', async () => {
    mocks.findFirst.mockResolvedValue(null)
    const res = await platformGet(req(), ctx('nope'))
    expect(res.status).toBe(404)
    expect(mocks.runSecurityAdvisor).not.toHaveBeenCalled()
  })

  it('503 when the project database cannot be read', async () => {
    mocks.runSecurityAdvisor.mockRejectedValue(new AdvisorUnavailableError())
    expect((await platformGet(req(), ctx())).status).toBe(503)
  })
})

describe('RBAC: who holds db:inspect', () => {
  // The routes above trust requireProjectPermission(..., 'db:inspect'). This pins the built-in
  // roles, so a change to the presets cannot widen or narrow the advisor silently. Non-members are
  // refused inside requireProjectPermission and are attacked in tests/isolation.
  it.each(['viewer', 'developer', 'admin', 'owner', 'member'])('built-in role %s holds db:inspect', (role) => {
    expect(permissionsForRole(role)).toContain('db:inspect')
  })

  it('an unknown or empty role falls back to viewer, never to something stronger', () => {
    for (const role of ['stranger', '', null, undefined]) {
      expect(permissionsForRole(role)).toEqual(permissionsForRole('viewer'))
    }
  })

  it('db:inspect is an organisation permission, not a platform-wide one', () => {
    expect(ORG_PERMISSIONS).toContain('db:inspect')
  })
})
