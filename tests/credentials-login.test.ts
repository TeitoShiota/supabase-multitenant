import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { authorizeCredentials, type LoginUser } from '@/lib/credentials-login'
import { LOGIN_LIMITS, type ThrottleStore } from '@/lib/login-throttle'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const PASSWORD = 'correct horse battery'
let hash: string
let cheapDummy: string
beforeAll(async () => {
  hash = await bcrypt.hash(PASSWORD, 4)
  cheapDummy = await bcrypt.hash('unused-dummy', 4)
})

const user = () => ({
  id: 'u1',
  email: 'owner@example.com',
  name: 'Owner',
  image: null,
  role: 'owner',
  password: hash,
  disabled: false,
})

function setup(overrides: Partial<{ user: LoginUser; store: ThrottleStore }> = {}) {
  const mem = createMemoryThrottleStore()
  const findUser = vi.fn(async (email: string) =>
    email === 'owner@example.com' ? (overrides.user ?? user()) : null,
  )
  const compare = vi.fn((p: string, h: string) => bcrypt.compare(p, h))
  const deps = { store: overrides.store ?? mem.store, findUser, compare, now: () => new Date('2026-12-24T10:00:00Z'), dummyHash: cheapDummy }
  const req = (ip = '203.0.113.7') => ({ headers: new Headers({ 'x-forwarded-for': ip }) })
  return { deps, findUser, compare, req, mem }
}

describe('authorizeCredentials', () => {
  it('signs in with the right password, trimming and lowercasing the email', async () => {
    const { deps, req } = setup()
    const out = await authorizeCredentials({ email: '  Owner@Example.COM ', password: PASSWORD }, req(), deps)
    expect(out).toMatchObject({ id: 'u1', email: 'owner@example.com', role: 'owner' })
    expect(out).not.toHaveProperty('password')
  })

  it('returns null for wrong password, unknown email, disabled user and empty fields', async () => {
    const { deps, req } = setup()
    expect(await authorizeCredentials({ email: 'owner@example.com', password: 'nope' }, req(), deps)).toBeNull()
    expect(await authorizeCredentials({ email: 'ghost@example.com', password: 'nope' }, req(), deps)).toBeNull()
    expect(await authorizeCredentials({ email: '', password: 'x' }, req(), deps)).toBeNull()
    expect(await authorizeCredentials({}, req(), deps)).toBeNull()
    const d = setup({ user: { ...user(), disabled: true } })
    expect(await authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, d.req(), d.deps)).toBeNull()
  })

  it('15 fast wrong logins: only 5 reach the password check, the rest are blocked', async () => {
    const { deps, req, compare } = setup()
    const outcomes: string[] = []
    for (let i = 0; i < 15; i++) {
      try {
        const r = await authorizeCredentials({ email: 'owner@example.com', password: `wrong-${i}` }, req(), deps)
        outcomes.push(r === null ? 'denied' : 'signed-in')
      } catch (e: unknown) {
        outcomes.push((e as { code: string }).code)
      }
    }
    expect(outcomes.slice(0, 5)).toEqual(Array(5).fill('denied'))
    expect(outcomes.slice(5)).toEqual(Array(10).fill('too_many_attempts'))
    expect(compare).toHaveBeenCalledTimes(LOGIN_LIMITS.email)
  })

  it('a locked account refuses even the correct password, and does not run bcrypt', async () => {
    const { deps, req, compare } = setup()
    for (let i = 0; i < 5; i++) await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(), deps)
    compare.mockClear()
    await expect(
      authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req(), deps),
    ).rejects.toMatchObject({ code: 'too_many_attempts' })
    expect(compare).not.toHaveBeenCalled()
  })

  it('the lock is per email: another account from the same IP still signs in', async () => {
    const { deps, req } = setup()
    for (let i = 0; i < 6; i++) {
      await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(), deps).catch(() => null)
    }
    // ghost@ is a different address with its own counter.
    expect(await authorizeCredentials({ email: 'ghost@example.com', password: 'bad' }, req(), deps)).toBeNull()
  })

  it('locks a non-existent address too, so a lock does not reveal that an account exists', async () => {
    const { deps, req } = setup()
    const outcomes: string[] = []
    for (let i = 0; i < 7; i++) {
      outcomes.push(
        await authorizeCredentials({ email: 'ghost@example.com', password: 'bad' }, req(), deps).then(
          () => 'denied',
          (e) => e.code,
        ),
      )
    }
    expect(outcomes).toEqual([...Array(5).fill('denied'), 'too_many_attempts', 'too_many_attempts'])
  })

  it('per-IP limit: one IP rotating through many emails is blocked, another IP is not', async () => {
    const { deps, req } = setup()
    let blockedAt = -1
    for (let i = 0; i < 30; i++) {
      try {
        await authorizeCredentials({ email: `user${i}@example.com`, password: 'bad' }, req('198.51.100.1'), deps)
      } catch (e: unknown) {
        blockedAt = i
        expect((e as { code: string }).code).toBe('too_many_attempts')
        break
      }
    }
    expect(blockedAt).toBe(LOGIN_LIMITS.ip)
    expect(await authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req('198.51.100.2'), deps)).not.toBeNull()
  })

  it('spoofing a different X-Forwarded-For does not shake off the email lock', async () => {
    const { deps, req } = setup()
    for (let i = 0; i < 5; i++) {
      await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(`198.51.100.${i + 10}`), deps)
    }
    await expect(
      authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req('192.0.2.77'), deps),
    ).rejects.toMatchObject({ code: 'too_many_attempts' })
  })

  it('100 parallel guesses get only 5 password checks (no check-then-use race)', async () => {
    const { deps, req, compare } = setup()
    const settled = await Promise.allSettled(
      Array.from({ length: 100 }, (_, i) =>
        authorizeCredentials({ email: 'owner@example.com', password: `g${i}` }, req(), deps),
      ),
    )
    expect(compare.mock.calls.length).toBe(LOGIN_LIMITS.email)
    expect(settled.filter((s) => s.status === 'rejected')).toHaveLength(95)
  })

  it('a successful login clears the email counter and refunds the IP attempt', async () => {
    const { deps, req, mem } = setup()
    for (let i = 0; i < 4; i++) await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(), deps)
    await authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req(), deps)
    // Four more wrong guesses are fine again: the counter restarted.
    for (let i = 0; i < 4; i++) {
      expect(await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(), deps)).toBeNull()
    }
    const ipRows = [...mem.rows.entries()].filter(([k]) => k.startsWith('ip:'))
    expect(ipRows).toHaveLength(1)
    expect(ipRows[0][1].attempts).toBe(8) // 4 + 4 failures; the success cost nothing
  })

  it('an attacker cannot buy guesses by logging in to their own account in between', async () => {
    const { deps, req } = setup()
    let guesses = 0
    for (let i = 0; i < 60; i++) {
      try {
        await authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req('198.51.100.50'), deps) // own login
        await authorizeCredentials({ email: `victim${i}@example.com`, password: 'guess' }, req('198.51.100.50'), deps)
        guesses++
      } catch {
        break
      }
    }
    expect(guesses).toBeLessThanOrEqual(LOGIN_LIMITS.ip)
  })

  it('fails closed when the throttle store is down: no sign-in, no password check', async () => {
    const broken: ThrottleStore = {
      hit: async () => { throw new Error('db down') },
      lock: async () => { throw new Error('db down') },
      refund: async () => { throw new Error('db down') },
      remove: async () => { throw new Error('db down') },
      purgeExpired: async () => { throw new Error('db down') },
    }
    const { deps, req, compare } = setup({ store: broken })
    await expect(
      authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req(), deps),
    ).rejects.toThrow('db down')
    expect(compare).not.toHaveBeenCalled()
  })

  it('rejects hostile input without querying the user table or crashing', async () => {
    const { deps, req, findUser } = setup()
    const bad: Record<string, unknown>[] = [
      { email: 'a\u0000@example.com', password: 'x' },
      { email: 'a@example.com\n', password: 'x' }, // trims to a valid address: allowed to proceed
      { email: 'x'.repeat(300) + '@example.com', password: 'x' },
      { email: { $ne: '' }, password: 'x' },
      { email: ['owner@example.com'], password: 'x' },
      { email: 'owner@example.com', password: 'p'.repeat(100_000) },
    ]
    for (const c of bad) {
      const r = await authorizeCredentials(c, req(), deps).catch((e) => e)
      expect(r === null || r?.code === 'too_many_attempts').toBe(true)
    }
    for (const call of findUser.mock.calls) expect(call[0]).not.toMatch(/\u0000|^x{300}/)
    expect(findUser.mock.calls.some((c) => c[0].length > 254)).toBe(false)
  })

  it('works without a client IP (no proxy header): the email limit still holds', async () => {
    const { deps } = setup()
    const noIp = { headers: new Headers() }
    const outcomes: string[] = []
    for (let i = 0; i < 7; i++) {
      outcomes.push(
        await authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, noIp, deps).then(
          () => 'denied',
          (e) => e.code,
        ),
      )
    }
    expect(outcomes.slice(5)).toEqual(['too_many_attempts', 'too_many_attempts'])
  })

  it('runs a password check for unknown users too (no timing tell)', async () => {
    const { deps, req, compare } = setup()
    await authorizeCredentials({ email: 'ghost@example.com', password: 'x' }, req(), deps)
    expect(compare).toHaveBeenCalledTimes(1)
  })
})
