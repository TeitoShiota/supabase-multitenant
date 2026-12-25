import { describe, expect, it } from 'vitest'
import {
  LOGIN_LIMITS,
  clientIp,
  consumeAttempt,
  throttleKey,
} from '@/lib/login-throttle'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const T0 = new Date('2026-12-24T10:00:00Z')
const at = (ms: number) => new Date(T0.getTime() + ms)

describe('consumeAttempt', () => {
  it('allows the first 5 attempts per email and blocks the 6th', async () => {
    const { store } = createMemoryThrottleStore()
    const results = []
    for (let i = 0; i < 7; i++) results.push(await consumeAttempt(store, 'email', 'a@x.dk', at(i)))
    expect(results.map((r) => r.allowed)).toEqual([true, true, true, true, true, false, false])
  })

  it('locks for 15 minutes from the first blocked attempt and does not extend the lock', async () => {
    const { store } = createMemoryThrottleStore()
    for (let i = 0; i < 6; i++) await consumeAttempt(store, 'email', 'a@x.dk', at(1000))
    const early = await consumeAttempt(store, 'email', 'a@x.dk', at(60_000))
    expect(early.allowed).toBe(false)
    expect(early.retryAfterSeconds).toBe(15 * 60 - 59)
    // A hammering attacker does not push the unlock time out.
    for (let i = 0; i < 50; i++) await consumeAttempt(store, 'email', 'a@x.dk', at(120_000))
    const later = await consumeAttempt(store, 'email', 'a@x.dk', at(1000 + 15 * 60_000 - 1))
    expect(later.allowed).toBe(false)
    const after = await consumeAttempt(store, 'email', 'a@x.dk', at(1000 + 15 * 60_000))
    expect(after.allowed).toBe(true)
  })

  it('starts a fresh window once the old one has expired', async () => {
    const { store } = createMemoryThrottleStore()
    for (let i = 0; i < 5; i++) await consumeAttempt(store, 'email', 'a@x.dk', at(i))
    const next = await consumeAttempt(store, 'email', 'a@x.dk', at(LOGIN_LIMITS.windowMs + 10))
    expect(next.allowed).toBe(true)
    // ...and that new window counts from 1, not from the old 6.
    for (let i = 0; i < 4; i++) {
      expect((await consumeAttempt(store, 'email', 'a@x.dk', at(LOGIN_LIMITS.windowMs + 20))).allowed).toBe(true)
    }
    expect((await consumeAttempt(store, 'email', 'a@x.dk', at(LOGIN_LIMITS.windowMs + 30))).allowed).toBe(false)
  })

  it('keeps emails and IPs apart, and IP allows more than an email', async () => {
    const { store } = createMemoryThrottleStore()
    for (let i = 0; i < 6; i++) await consumeAttempt(store, 'email', 'a@x.dk', at(i))
    expect((await consumeAttempt(store, 'email', 'b@x.dk', at(10))).allowed).toBe(true)
    const ip = []
    for (let i = 0; i < 21; i++) ip.push((await consumeAttempt(store, 'ip', '203.0.113.9', at(i))).allowed)
    expect(ip.filter(Boolean)).toHaveLength(LOGIN_LIMITS.ip)
    expect(LOGIN_LIMITS.ip).toBeGreaterThan(LOGIN_LIMITS.email)
  })

  it('counts a burst of concurrent attempts atomically: only 5 get through', async () => {
    const { store } = createMemoryThrottleStore()
    const burst = await Promise.all(
      Array.from({ length: 100 }, () => consumeAttempt(store, 'email', 'a@x.dk', T0)),
    )
    expect(burst.filter((r) => r.allowed)).toHaveLength(LOGIN_LIMITS.email)
  })

  it('stores a hash, never the address, and survives hostile input as a key', () => {
    const key = throttleKey('email', 'victim@x.dk')
    expect(key).toMatch(/^email:[0-9a-f]{64}$/)
    expect(key).not.toContain('victim')
    expect(throttleKey('email', 'a\u0000b\n; DROP TABLE users')).toMatch(/^email:[0-9a-f]{64}$/)
    expect(throttleKey('email', 'x'.repeat(1_000_000))).toMatch(/^email:[0-9a-f]{64}$/)
    expect(throttleKey('ip', '1.2.3.4')).not.toBe(throttleKey('email', '1.2.3.4'))
  })
})

describe('clientIp', () => {
  const h = (o: Record<string, string>) => new Headers(o)

  it('uses the entry the trusted proxy appended (right-most), not what the client sent', () => {
    expect(clientIp(h({ 'x-forwarded-for': '6.6.6.6, 203.0.113.7' }))).toBe('203.0.113.7')
    expect(clientIp(h({ 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 203.0.113.7' }))).toBe('203.0.113.7')
  })

  it('falls back to x-real-ip, then to null', () => {
    expect(clientIp(h({ 'x-real-ip': '198.51.100.2' }))).toBe('198.51.100.2')
    expect(clientIp(h({}))).toBeNull()
  })

  it('rejects values that are not IP addresses', () => {
    expect(clientIp(h({ 'x-forwarded-for': 'not-an-ip' }))).toBeNull()
    expect(clientIp(h({ 'x-forwarded-for': "1.2.3.4'; DROP TABLE x;--" }))).toBeNull()
    expect(clientIp(h({ 'x-forwarded-for': '' }))).toBeNull()
  })

  it('buckets IPv6 by /64 so one prefix cannot rotate through addresses', () => {
    const a = clientIp(h({ 'x-forwarded-for': '2001:db8:1:2:aaaa:bbbb:cccc:dddd' }))
    const b = clientIp(h({ 'x-forwarded-for': '2001:db8:1:2::1' }))
    const c = clientIp(h({ 'x-forwarded-for': '2001:db8:1:3::1' }))
    expect(a).toBe(b)
    expect(a).not.toBe(c)
  })

  it('treats an IPv4-mapped IPv6 address as the IPv4 address', () => {
    expect(clientIp(h({ 'x-forwarded-for': '::ffff:203.0.113.7' }))).toBe('203.0.113.7')
  })
})
