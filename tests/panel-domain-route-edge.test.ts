import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

// The panel's own custom domain is served where the panel is. PLATFORM_EDGE_ADDRESSES describes the
// tenant edge and must not change how this route decides `panel_domain_verified`.
const resolve4 = vi.fn<(host: string) => Promise<string[]>>()
vi.mock('dns', () => ({ promises: { resolve4: (host: string) => resolve4(host) }, default: {} }))

const h = vi.hoisted(() => ({ upsert: vi.fn() }))
vi.mock('@/lib/db', () => ({ prisma: { panelSettings: { upsert: h.upsert, findUnique: vi.fn() } } }))
vi.mock('@/lib/api-auth', () => ({ getSession: vi.fn(), unauthorized: vi.fn() }))
vi.mock('@/lib/access', () => ({ recordAudit: vi.fn(), requirePanelOwner: async () => ({ session: { user: { id: 'u1' } } }) }))
vi.mock('@/lib/traefik', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/traefik')>()),
  generatePanelTraefikConfig: vi.fn(),
}))

import { PUT } from '@/app/api/settings/panel-domain/route'

const put = (domain: string) =>
  PUT(new NextRequest('http://localhost/api/settings/panel-domain', { method: 'PUT', body: JSON.stringify({ domain }) }))
const storedVerified = () =>
  h.upsert.mock.calls.find((c) => c[0].where.key === 'panel_domain_verified')?.[0].update.value

const ENV_KEYS = ['PLATFORM_EDGE_ADDRESSES', 'AUTH_URL', 'NEXTAUTH_URL'] as const
const saved: Record<string, string | undefined> = {}

beforeEach(() => {
  for (const key of ENV_KEYS) {
    saved[key] = process.env[key]
    delete process.env[key]
  }
  process.env.AUTH_URL = 'https://panel.example.com'
  resolve4.mockReset()
  h.upsert.mockReset()
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key]
    else process.env[key] = saved[key]
  }
  vi.restoreAllMocks()
})

describe('PUT /api/settings/panel-domain', () => {
  it.each([[undefined], ['203.0.113.7'], ['0.0.0.0']])(
    'verifies a domain on the panel host address when PLATFORM_EDGE_ADDRESSES=%s',
    async (edge) => {
      if (edge !== undefined) process.env.PLATFORM_EDGE_ADDRESSES = edge
      resolve4.mockResolvedValue(['198.51.100.1'])
      expect((await put('panel.customer.example')).status).toBe(200)
      expect(storedVerified()).toBe('true')
    },
  )

  it('does not verify a domain that points only at the tenant edge', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    resolve4.mockImplementation(async (host) => (host === 'panel.example.com' ? ['198.51.100.1'] : ['203.0.113.7']))
    expect((await put('panel.customer.example')).status).toBe(200)
    expect(storedVerified()).toBe('false')
  })
})
