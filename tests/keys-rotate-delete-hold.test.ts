import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * A key rotation that meets a running delete is refused by recreateServices. The route must say so
 * (409) instead of throwing out of the handler, and must not go on to wait for, or sync the gateway
 * for, containers that were never recreated.
 */
const mocks = vi.hoisted(() => ({
  recreateServices: vi.fn(),
  waitForServicesRunning: vi.fn(async () => ({ pending: [] as string[] })),
  syncSharedGateway: vi.fn(async () => ({ tenants: 0 })),
  recordAudit: vi.fn(async () => undefined),
}))

vi.mock('@/lib/api-auth', () => ({
  getSession: async () => ({ user: { id: 'u1', email: 'u@example.test' } }),
  notFound: () => Response.json({ error: 'Project not found' }, { status: 404 }),
}))
vi.mock('@/lib/api-tokens', () => ({
  apiTokenErrorResponse: () => Response.json({ error: 'token' }, { status: 401 }),
  requirePlatformAccess: async () => ({ userId: 'u1', email: 'u@example.test' }),
}))
vi.mock('@/lib/access', () => ({
  recordAudit: mocks.recordAudit,
  requireProjectPermission: async () => ({
    session: { user: { id: 'u1', email: 'u@example.test' } },
  }),
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: {
      findFirst: async () => ({ id: 'p1', slug: 'acme', organizationId: 'org-1' }),
    },
  },
}))
vi.mock('@/lib/project', () => ({ updateProjectEnvVars: async () => ({ success: true }) }))
vi.mock('@/lib/paths', () => ({ getProjectsBasePath: () => '/p/rot' }))
vi.mock('@/lib/tenant-gateway-apply', () => ({ syncSharedGateway: mocks.syncSharedGateway }))
vi.mock('@/lib/service-groups', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/service-groups')>()),
  recreateServices: mocks.recreateServices,
  waitForServicesRunning: mocks.waitForServicesRunning,
}))

import { ServiceGroupError } from '@/lib/service-groups'
import { POST } from '@/app/api/projects/[id]/keys/rotate/route'

const rotate = () =>
  POST(new Request('http://panel.test/api/projects/p1/keys/rotate', { method: 'POST' }) as never, {
    params: Promise.resolve({ id: 'p1' }),
  })

beforeEach(() => vi.clearAllMocks())

describe('key rotation against a delete', () => {
  it('answers 409 and does not wait, sync the gateway or audit a rotation that did not happen', async () => {
    mocks.recreateServices.mockRejectedValue(
      new ServiceGroupError('the project is being deleted; nothing was started')
    )
    const res = await rotate()
    expect(res.status).toBe(409)
    expect(String(((await res.json()) as { error: string }).error)).toMatch(/being deleted/)
    expect(mocks.waitForServicesRunning).not.toHaveBeenCalled()
    expect(mocks.syncSharedGateway).not.toHaveBeenCalled()
    expect(mocks.recordAudit).not.toHaveBeenCalled()
  })

  it('still rotates when no delete runs', async () => {
    mocks.recreateServices.mockResolvedValue(['auth'])
    const res = await rotate()
    expect(res.status).toBe(200)
    expect(mocks.syncSharedGateway).toHaveBeenCalledTimes(1)
  })

  it('does not hide other failures behind the 409', async () => {
    mocks.recreateServices.mockRejectedValue(new Error('docker exploded'))
    await expect(rotate()).rejects.toThrow('docker exploded')
  })
})
