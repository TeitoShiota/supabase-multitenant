import { beforeEach, describe, expect, it, vi } from 'vitest'

const getSessionUser = vi.fn()
const findUnique = vi.fn()
const syncExternalDb = vi.fn()
const projectsForGateway = vi.fn()

vi.mock('@/lib/auth', () => ({ getSessionUser: () => getSessionUser() }))
vi.mock('@/lib/db', () => ({ prisma: { user: { findUnique: (a: unknown) => findUnique(a) } } }))
vi.mock('@/lib/external-db-apply', () => ({ syncExternalDb: (...a: unknown[]) => syncExternalDb(...a) }))
vi.mock('@/lib/tenant-gateway-apply', () => ({ projectsForGateway: () => projectsForGateway() }))

import { POST } from '@/app/api/external-db/sync/route'

describe('POST /api/external-db/sync (RBAC matrix)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    projectsForGateway.mockResolvedValue([{ slug: 'a-1', env: { POSTGRES_PASSWORD: 'pw' } }])
    syncExternalDb.mockResolvedValue({ enabled: true, registered: ['a-1'], unchanged: [], skipped: [], recreated: false })
  })

  it('unauthenticated -> 401, nothing runs', async () => {
    getSessionUser.mockResolvedValue(null)
    const res = await POST()
    expect(res.status).toBe(401)
    expect(syncExternalDb).not.toHaveBeenCalled()
  })

  it.each([
    ['member', { role: 'member', disabled: false }],
    ['viewer', { role: 'viewer', disabled: false }],
    ['developer', { role: 'developer', disabled: false }],
    ['look-alike role', { role: 'administrator', disabled: false }],
    ['disabled owner', { role: 'owner', disabled: true }],
    ['empty role', { role: '', disabled: false }],
    ['null role', { role: null, disabled: false }],
    ['disabled admin', { role: 'admin', disabled: true }],
    ['deleted user (no row)', null],
  ])('%s -> 404 (the endpoint is not discoverable), nothing runs', async (_label, record) => {
    getSessionUser.mockResolvedValue({ id: 'u1' })
    findUnique.mockResolvedValue(record)
    const res = await POST()
    expect(res.status).toBe(404)
    expect(syncExternalDb).not.toHaveBeenCalled()
    expect(projectsForGateway).not.toHaveBeenCalled()
  })

  it('reads the role from the database, not from the session', async () => {
    getSessionUser.mockResolvedValue({ id: 'u1', role: 'admin' })
    findUnique.mockResolvedValue({ role: 'member', disabled: false })
    expect((await POST()).status).toBe(404)
  })


  it('a failing sync is a 500 with a short message and no passwords', async () => {
    const adminRole = 'admin'
    getSessionUser.mockResolvedValue({ id: 'u1' })
    findUnique.mockResolvedValue({ role: adminRole, disabled: false })
    syncExternalDb.mockRejectedValue(new Error('docker is down ' + 'x'.repeat(1000)))
    const res = await POST()
    expect(res.status).toBe(500)
    const body = await res.json()
    expect(body.error.length).toBeLessThanOrEqual(300)
    expect(JSON.stringify(body)).not.toContain('"pw"')
  })

  it.each(['admin', 'owner', ' Admin '])('system admin role %j gets 200 and the sync result', async (role) => {
    getSessionUser.mockResolvedValue({ id: 'u1' })
    findUnique.mockResolvedValue({ role, disabled: false })
    const res = await POST()
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ registered: ['a-1'] })
  })

  it('an admin runs the sync once', async () => {
    const adminRole = 'admin'
    getSessionUser.mockResolvedValue({ id: 'u1' })
    findUnique.mockResolvedValue({ role: adminRole, disabled: false })
    const res = await POST()
    expect(res.status).toBe(200)
    expect(syncExternalDb).toHaveBeenCalledTimes(1)
  })
})

describe('POST /api/external-db/sync lifecycle guard', () => {
  it('hands the sync a guard, so a project being deleted is skipped instead of re-registered', async () => {
    getSessionUser.mockResolvedValue({ id: 'u1' })
    findUnique.mockResolvedValue({ role: 'admin', disabled: false })
    projectsForGateway.mockResolvedValue([{ slug: 'a-1', env: { POSTGRES_PASSWORD: 'pw' } }])
    syncExternalDb.mockResolvedValue({ enabled: true, registered: [], unchanged: [], skipped: [], recreated: false })
    await POST()
    expect(typeof syncExternalDb.mock.calls.at(-1)?.[2]).toBe('function')
  })
})
