import { describe, expect, it } from 'vitest'
import { clientIp } from '@/lib/login-throttle'

const h = (o: Record<string, string>) => new Headers(o)

describe('clientIp trust settings (LOGIN_TRUSTED_PROXY_HOPS)', () => {
  // Pins the documented caveat (.env.example): with one trusted hop the right-most entry is used, so a
  // client that reaches the panel port directly and sends its own X-Forwarded-For picks its own bucket.
  it('with a trusted hop, a client talking to the panel directly chooses its own bucket', () => {
    const a = clientIp(h({ 'x-forwarded-for': '198.51.100.1' }), 1)
    const b = clientIp(h({ 'x-forwarded-for': '198.51.100.2' }), 1)
    expect(a).not.toBe(b)
  })

  it('hops=0 trusts no proxy: forwarding headers are ignored, so they cannot pick a bucket', () => {
    expect(clientIp(h({ 'x-forwarded-for': '198.51.100.1' }), 0)).toBeNull()
    expect(clientIp(h({ 'x-real-ip': '198.51.100.2' }), 0)).toBeNull()
  })

  it('LOGIN_TRUSTED_PROXY_HOPS=0 reaches clientIp; garbage falls back to 1', () => {
    const prev = process.env.LOGIN_TRUSTED_PROXY_HOPS
    try {
      process.env.LOGIN_TRUSTED_PROXY_HOPS = '0'
      expect(clientIp(h({ 'x-forwarded-for': '198.51.100.1' }))).toBeNull()
      for (const bad of ['', 'abc', '-1', '11']) {
        process.env.LOGIN_TRUSTED_PROXY_HOPS = bad
        expect(clientIp(h({ 'x-forwarded-for': '6.6.6.6, 203.0.113.7' })), bad).toBe('203.0.113.7')
      }
    } finally {
      if (prev === undefined) delete process.env.LOGIN_TRUSTED_PROXY_HOPS
      else process.env.LOGIN_TRUSTED_PROXY_HOPS = prev
    }
  })
})
