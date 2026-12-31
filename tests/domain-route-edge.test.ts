import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

// The project domain route against the real address check, with only DNS, the database and the
// permission guard mocked, so a change to which addresses count as "this platform" shows up here.
const resolve4 = vi.fn<(host: string) => Promise<string[]>>()
vi.mock('dns', () => ({ promises: { resolve4: (host: string) => resolve4(host) }, default: {} }))

const h = vi.hoisted(() => ({
  project: {
    id: 'p1',
    slug: 'demo-123',
    domain: 'api.customer.example',
    studioDomain: null as string | null,
    domainVerified: false,
    studioDomainVerified: false,
    envVars: [{ key: 'GATEWAY_SLOT', value: '0' }],
  },
  update: vi.fn(),
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: {
      findFirst: vi.fn(async (args: { where: { OR?: unknown } }) => (args.where.OR ? h.project : null)),
      update: h.update,
    },
  },
}))
vi.mock('@/lib/api-auth', () => ({ getSession: async () => ({ user: { id: 'u1' } }), unauthorized: vi.fn() }))
vi.mock('@/lib/api-tokens', () => ({ apiTokenErrorResponse: vi.fn(), requirePlatformAccess: vi.fn() }))
vi.mock('@/lib/access', () => ({
  requireProjectPermission: async () => ({ session: { user: { id: 'u1', email: 'u@example.com' } } }),
}))
vi.mock('@/lib/tenant-provisioning', () => ({
  platformBaseDomainOrThrow: () => 'base.example',
  writeTenantRouterFile: vi.fn(),
}))
vi.mock('@/lib/tenant-gateway-apply', () => ({ syncSharedGateway: vi.fn() }))
vi.mock('@/lib/traefik', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/traefik')>()),
  getCertificateInfo: vi.fn(async () => null),
}))

import { GET, PUT } from '@/app/api/projects/[id]/domain/route'

const ctx = { params: Promise.resolve({ id: 'p1' }) }
const get = () => GET(new NextRequest('http://localhost/api/projects/p1/domain'), ctx)
const put = (body: unknown) =>
  PUT(new NextRequest('http://localhost/api/projects/p1/domain', { method: 'PUT', body: JSON.stringify(body) }), ctx)

const ENV_KEYS = ['PLATFORM_EDGE_ADDRESSES', 'AUTH_URL', 'NEXTAUTH_URL'] as const
const saved: Record<string, string | undefined> = {}

beforeEach(() => {
  for (const key of ENV_KEYS) {
    saved[key] = process.env[key]
    delete process.env[key]
  }
  process.env.AUTH_URL = 'https://panel.example.com'
  resolve4.mockReset()
  h.update.mockReset()
  h.update.mockImplementation(async ({ data }: { data: object }) => ({ ...h.project, ...data }))
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key]
    else process.env[key] = saved[key]
  }
  vi.restoreAllMocks()
})

const resolveAs = (panel: string[], customer: string[]) =>
  resolve4.mockImplementation(async (host) => (host === 'panel.example.com' ? panel : customer))

describe('GET /api/projects/[id]/domain: CNAME hint', () => {
  it('offers the panel host as a CNAME target when no edge list is set', async () => {
    resolveAs(['198.51.100.1'], ['198.51.100.1'])
    const body = await (await get()).json()
    expect(body.dns.expected).toEqual(['198.51.100.1'])
    expect(body.dns.cname).toEqual([{ type: 'CNAME', name: 'api.customer.example', value: 'panel.example.com' }])
  })

  it('offers only A records when an edge list is set, because the panel host may not resolve there', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    resolveAs(['198.51.100.1'], ['203.0.113.7'])
    const body = await (await get()).json()
    expect(body.status).toBe('verified')
    expect(body.dns.expected).toEqual(['203.0.113.7'])
    expect(body.dns.cname).toEqual([])
    expect(body.dns.a).toEqual([{ type: 'A', name: 'api.customer.example', value: '203.0.113.7' }])
  })

  it('keeps the CNAME hint when the edge list holds only invalid entries (falls back to the panel host)', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '0.0.0.0, 10.0.0.0/8'
    resolveAs(['198.51.100.1'], ['198.51.100.1'])
    const body = await (await get()).json()
    expect(body.dns.cname).toHaveLength(1)
  })
})

describe('tenant domains use the edge list, on every route that verifies one', () => {
  beforeEach(() => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
  })

  it('GET reports a domain on the edge as verified and one on the panel host as failed', async () => {
    resolveAs(['198.51.100.1'], ['203.0.113.7'])
    expect((await (await get()).json()).status).toBe('verified')
    resolveAs(['198.51.100.1'], ['198.51.100.1'])
    expect((await (await get()).json()).status).toBe('failed')
  })

  it('PUT stores domainVerified from the edge list', async () => {
    resolveAs(['198.51.100.1'], ['203.0.113.7'])
    const res = await put({ domain: 'api.customer.example' })
    expect(res.status).toBe(200)
    expect(h.update.mock.calls[0][0].data.domainVerified).toBe(true)
  })

  it('PUT verifies the Studio domain against the edge list too', async () => {
    resolveAs(['198.51.100.1'], ['203.0.113.7'])
    const res = await put({ studioDomain: 'studio.customer.example' })
    expect(res.status).toBe(200)
    expect(h.update.mock.calls[0][0].data.studioDomainVerified).toBe(true)
  })
})
