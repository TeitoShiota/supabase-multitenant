import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// Reviewer attack tests for PLATFORM_EDGE_ADDRESSES: multi-record domains, the dual-edge window,
// env files with CRLF/tab separators, and a tenant check on a deployment with no panel URL.
const resolve4 = vi.fn<(host: string) => Promise<string[]>>()
vi.mock('dns', () => ({ promises: { resolve4: (host: string) => resolve4(host) }, default: {} }))

import { configuredEdgeAddresses, verifyDomain } from '../src/lib/traefik'

const ENV_KEYS = ['PLATFORM_EDGE_ADDRESSES', 'AUTH_URL', 'NEXTAUTH_URL'] as const
const saved: Record<string, string | undefined> = {}

beforeEach(() => {
  for (const key of ENV_KEYS) {
    saved[key] = process.env[key]
    delete process.env[key]
  }
  resolve4.mockReset()
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key]
    else process.env[key] = saved[key]
  }
  vi.restoreAllMocks()
})

const PANEL = 'panel.example.com'
const resolveAs = (panel: string[], customer: string[]) =>
  resolve4.mockImplementation(async (host) => (host === PANEL ? panel : customer))

describe('edge addresses: review attacks', () => {
  it('verifies a domain with several A records when one of them is an edge address', async () => {
    process.env.AUTH_URL = `https://${PANEL}`
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    resolveAs(['198.51.100.1'], ['198.51.100.50', '203.0.113.7'])
    expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('verified')
    // The same records do not verify the panel's own domain: none of them is the panel host's.
    expect((await verifyDomain('panel.customer.example')).status).toBe('failed')
  })

  it('dual-edge window: a domain on either listed edge verifies, the unlisted panel address does not', async () => {
    process.env.AUTH_URL = `https://${PANEL}`
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7 198.51.100.9'
    for (const edge of ['203.0.113.7', '198.51.100.9']) {
      resolveAs(['198.51.100.1'], [edge])
      expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('verified')
    }
    resolveAs(['198.51.100.1'], ['198.51.100.1'])
    expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('failed')
  })

  it('reads a value written with CRLF line ends and tabs, as env files edited on Windows have', () => {
    expect(
      configuredEdgeAddresses({ PLATFORM_EDGE_ADDRESSES: '203.0.113.7\r\n\t198.51.100.9\r\n' })
    ).toEqual(['203.0.113.7', '198.51.100.9'])
  })

  it('uses the edge list for a tenant domain even when no panel URL is configured', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    resolveAs([], ['203.0.113.7'])
    const check = await verifyDomain('api.customer.example', 'tenant')
    expect(check).toEqual({ status: 'verified', addresses: ['203.0.113.7'], expected: ['203.0.113.7'] })
    expect(resolve4).not.toHaveBeenCalledWith(PANEL)
    // Without the list and without a panel URL nothing can verify: there is nothing to compare with.
    delete process.env.PLATFORM_EDGE_ADDRESSES
    expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('failed')
  })
})
