import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// `verifyDomain` and `platformAddresses` import `dns` lazily, so a module mock reaches them.
const resolve4 = vi.fn<(host: string) => Promise<string[]>>()
vi.mock('dns', () => ({ promises: { resolve4: (host: string) => resolve4(host) }, default: {} }))

import { configuredEdgeAddresses, platformAddresses, verifyDomain, verifyDomainDNS } from '../src/lib/traefik'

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

describe('configuredEdgeAddresses', () => {
  const parse = (value: string | undefined) =>
    configuredEdgeAddresses(value === undefined ? {} : { PLATFORM_EDGE_ADDRESSES: value })

  it('is empty when unset, blank or only separators', () => {
    expect(parse(undefined)).toEqual([])
    expect(parse('')).toEqual([])
    expect(parse('  \n ')).toEqual([])
    expect(parse(' , ,, ')).toEqual([])
  })

  it('accepts comma, space and newline separated IPv4 addresses and drops duplicates', () => {
    expect(parse('203.0.113.7, 198.51.100.9\n203.0.113.7')).toEqual(['203.0.113.7', '198.51.100.9'])
  })

  it.each([
    ['CIDR', '203.0.113.0/24'],
    ['IPv6', '2001:db8::1'],
    ['hostname', 'edge.example.com'],
    ['unspecified', '0.0.0.0'],
    ['loopback', '127.0.0.1'],
    ['link-local', '169.254.169.254'],
    ['multicast / reserved', '255.255.255.255'],
    ['out-of-range octet', '256.1.1.1'],
    ['leading zeros', '010.1.1.1'],
    ['trailing junk', '203.0.113.7;rm'],
    ['wildcard', '*'],
    ['fullwidth digits', '２０３.０.１１３.７'],
    ['embedded newline injection', '203.0.113.7\\nFOO=bar'],
    ['port suffix', '203.0.113.7:443'],
  ])('drops a %s entry instead of widening what counts as verified', (_label, entry) => {
    expect(parse(`${entry}, 203.0.113.7`)).toEqual(['203.0.113.7'])
  })

  it('never echoes a rejected value into the log', () => {
    parse('s3cr3t-looking-value, 203.0.113.7')
    const logged = vi.mocked(console.warn).mock.calls.flat().join(' ')
    expect(logged).not.toContain('s3cr3t-looking-value')
  })

  it('handles a megabyte of input without hanging and stays bounded', () => {
    const huge = '203.0.113.7,'.repeat(100_000)
    expect(parse(huge)).toEqual(['203.0.113.7'])
    expect(parse('x'.repeat(1_000_000))).toEqual([])
  })

  it('is bounded: a huge list cannot grow the accepted set without limit', () => {
    const many = Array.from({ length: 500 }, (_, i) => `203.0.${Math.floor(i / 250)}.${(i % 250) + 1}`).join(',')
    expect(parse(many).length).toBeLessThanOrEqual(16)
  })
})

describe('platformAddresses', () => {
  it('uses the configured edge addresses and does not resolve the panel host', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    process.env.AUTH_URL = 'https://panel.example.com'
    expect(await platformAddresses('tenant')).toEqual(['203.0.113.7'])
    expect(resolve4).not.toHaveBeenCalled()
  })

  it('falls back to the panel host when nothing is configured (unchanged behaviour)', async () => {
    process.env.AUTH_URL = 'https://panel.example.com'
    resolve4.mockResolvedValue(['198.51.100.1'])
    expect(await platformAddresses('tenant')).toEqual(['198.51.100.1'])
    expect(resolve4).toHaveBeenCalledWith('panel.example.com')
  })

  it('falls back to the panel host when every configured entry is invalid', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '0.0.0.0, 10.0.0.0/8'
    process.env.AUTH_URL = 'https://panel.example.com'
    resolve4.mockResolvedValue(['198.51.100.1'])
    expect(await platformAddresses('tenant')).toEqual(['198.51.100.1'])
  })

  it('returns nothing, not a throw, when there is neither a list nor a panel URL', async () => {
    expect(await platformAddresses('tenant')).toEqual([])
  })
})

describe('verifyDomain with an edge address list', () => {
  beforeEach(() => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7, 203.0.113.8'
    process.env.AUTH_URL = 'https://panel.example.com'
  })

  it('verifies a domain that points at the edge, though the panel host resolves elsewhere', async () => {
    resolve4.mockImplementation(async (host) => (host === 'api.customer.example' ? ['203.0.113.8'] : ['198.51.100.1']))
    const check = await verifyDomain('api.customer.example', 'tenant')
    expect(check.status).toBe('verified')
    expect(check.expected).toEqual(['203.0.113.7', '203.0.113.8'])
  })

  it('fails a domain that still points at the panel host address', async () => {
    resolve4.mockImplementation(async (host) => (host === 'api.customer.example' ? ['198.51.100.1'] : ['198.51.100.1']))
    expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('failed')
  })

  it('stays pending while the name does not resolve', async () => {
    resolve4.mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }))
    expect((await verifyDomain('api.customer.example', 'tenant')).status).toBe('pending')
  })

  it('does not verify a domain that resolves to a rejected entry such as 0.0.0.0', async () => {
    process.env.PLATFORM_EDGE_ADDRESSES = '0.0.0.0'
    delete process.env.AUTH_URL
    resolve4.mockResolvedValue(['0.0.0.0'])
    const check = await verifyDomain('api.customer.example', 'tenant')
    expect(check.expected).toEqual([])
    expect(check.status).toBe('failed')
  })
})

describe('panel scope ignores the edge list', () => {
  beforeEach(() => {
    process.env.PLATFORM_EDGE_ADDRESSES = '203.0.113.7'
    process.env.AUTH_URL = 'https://panel.example.com'
  })

  it('platformAddresses() defaults to the panel host, never the edge list', async () => {
    resolve4.mockResolvedValue(['198.51.100.1'])
    expect(await platformAddresses()).toEqual(['198.51.100.1'])
    expect(await platformAddresses('panel')).toEqual(['198.51.100.1'])
    expect(resolve4).toHaveBeenCalledWith('panel.example.com')
  })

  it("verifies the panel's own custom domain against the panel host when the edge list is set", async () => {
    resolve4.mockResolvedValue(['198.51.100.1'])
    expect((await verifyDomain('panel.customer.example')).status).toBe('verified')
    expect(await verifyDomainDNS('panel.customer.example')).toBe(true)
  })

  it('does not verify a panel domain that points only at the tenant edge', async () => {
    resolve4.mockImplementation(async (host) => (host === 'panel.example.com' ? ['198.51.100.1'] : ['203.0.113.7']))
    expect(await verifyDomainDNS('panel.customer.example')).toBe(false)
    expect((await verifyDomain('panel.customer.example', 'tenant')).status).toBe('verified')
  })
})
