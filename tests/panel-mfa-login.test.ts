import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it, vi } from 'vitest'

import {
  InvalidMfaCodeError,
  MfaRequiredError,
  TooManyAttemptsError,
  authorizeCredentials,
  type LoginUser,
  type MfaDeps,
} from '@/lib/credentials-login'
import {
  deriveKey,
  encryptSecret,
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCode,
  totpAt,
} from '@/lib/panel-totp'
import { LOGIN_LIMITS } from '@/lib/login-throttle'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const PASSWORD = 'correct horse battery'
const NOW = new Date('2026-12-26T10:00:15Z')
const key = deriveKey('throwaway-auth-secret-for-tests')!
let hash: string
let dummy: string
beforeAll(async () => {
  hash = await bcrypt.hash(PASSWORD, 4)
  dummy = await bcrypt.hash('unused', 4)
})

/** In-memory stand-in for the two conditional UPDATEs the real deps run. */
function world(opts: { secret?: string; enabled?: boolean; lastStep?: number | null; mfaKey?: Buffer | null } = {}) {
  const secret = opts.secret ?? generateSecret()
  const recovery = generateRecoveryCodes()
  const state = {
    lastStep: opts.lastStep ?? null,
    hashes: recovery.map((c) => hashRecoveryCode(c, key)),
  }
  const user = (): LoginUser => ({
    id: 'u1',
    email: 'owner@example.com',
    name: 'Owner',
    image: null,
    role: 'owner',
    password: hash,
    disabled: false,
    totpSecret: opts.enabled === false ? null : encryptSecret(secret, key),
    totpEnabledAt: opts.enabled === false ? null : new Date('2026-12-01T00:00:00Z'),
    get totpLastStep() {
      return state.lastStep
    },
    get totpRecoveryHashes() {
      return state.hashes
    },
  })
  // `UPDATE users SET totp_last_step = $step WHERE id = $id AND (totp_last_step IS NULL OR totp_last_step < $step)`
  const claimStep = vi.fn(async (_id: string, step: number) => {
    if (state.lastStep !== null && state.lastStep >= step) return false
    state.lastStep = step
    return true
  })
  const consumeRecovery = vi.fn(async (_id: string, h: string) => {
    const i = state.hashes.indexOf(h)
    if (i < 0) return false
    state.hashes.splice(i, 1)
    return true
  })
  const mfa: MfaDeps = { key: opts.mfaKey === undefined ? key : opts.mfaKey, claimStep, consumeRecovery }
  const mem = createMemoryThrottleStore()
  const compare = vi.fn((p: string, h: string) => bcrypt.compare(p, h))
  const deps = { store: mem.store, findUser: async () => user(), compare, now: () => NOW, dummyHash: dummy, mfa }
  const req = (ip = '203.0.113.7') => ({ headers: new Headers({ 'x-forwarded-for': ip }) })
  const login = (extra: Record<string, unknown> = {}, ip?: string) =>
    authorizeCredentials({ email: 'owner@example.com', password: PASSWORD, ...extra }, req(ip), deps)
  return { secret, recovery, state, claimStep, consumeRecovery, login, deps, req, mem, user }
}

describe('sign-in with TOTP MFA', () => {
  it('asks for a code after a correct password, and does not sign in', async () => {
    const w = world()
    await expect(w.login()).rejects.toBeInstanceOf(MfaRequiredError)
    await expect(w.login({ code: '' })).rejects.toBeInstanceOf(MfaRequiredError)
  })

  it('does not reveal MFA to someone with the wrong password', async () => {
    const w = world()
    await expect(w.login({ password: 'wrong' })).resolves.toBeNull()
    await expect(w.login({ password: 'wrong', code: totpAt(w.secret, NOW.getTime()) })).resolves.toBeNull()
  })

  it('signs in with a valid code and records the step', async () => {
    const w = world()
    const out = await w.login({ code: totpAt(w.secret, NOW.getTime()) })
    expect(out).toMatchObject({ id: 'u1', email: 'owner@example.com' })
    expect(out).not.toHaveProperty('totpSecret')
    expect(w.state.lastStep).toBe(Math.floor(NOW.getTime() / 30000))
  })

  it('accepts a code typed with a space', async () => {
    const w = world()
    const c = totpAt(w.secret, NOW.getTime())
    await expect(w.login({ code: `${c.slice(0, 3)} ${c.slice(3)}` })).resolves.toMatchObject({ id: 'u1' })
  })

  it('refuses a wrong code, a replayed code and a code from another secret', async () => {
    const w = world()
    const good = totpAt(w.secret, NOW.getTime())
    await expect(w.login({ code: good === '000000' ? '000001' : '000000' })).rejects.toBeInstanceOf(InvalidMfaCodeError)
    await expect(w.login({ code: totpAt(generateSecret(), NOW.getTime()) })).rejects.toBeInstanceOf(InvalidMfaCodeError)
    await expect(w.login({ code: good })).resolves.toMatchObject({ id: 'u1' })
    await expect(w.login({ code: good })).rejects.toBeInstanceOf(InvalidMfaCodeError)
    // an older step inside the window is also spent once a newer one was used
    await expect(w.login({ code: totpAt(w.secret, NOW.getTime() - 30000) })).rejects.toBeInstanceOf(InvalidMfaCodeError)
  })

  it('lets only one of many parallel requests use the same code', async () => {
    const w = world()
    const code = totpAt(w.secret, NOW.getTime())
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => w.login({ code })))
    expect(results.filter((r) => r.status === 'fulfilled' && r.value)).toHaveLength(1)
  })

  it('takes a recovery code once, in any spacing or case', async () => {
    const w = world()
    const code = w.recovery[0]
    await expect(w.login({ code: ` ${code.toUpperCase()} ` })).resolves.toMatchObject({ id: 'u1' })
    expect(w.state.hashes).toHaveLength(9)
    await expect(w.login({ code })).rejects.toBeInstanceOf(InvalidMfaCodeError)
    // the other nine still work
    await expect(w.login({ code: w.recovery[1] })).resolves.toMatchObject({ id: 'u1' })
  })

  it('lets only one of many parallel requests spend a recovery code', async () => {
    const w = world()
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => w.login({ code: w.recovery[0] })))
    expect(results.filter((r) => r.status === 'fulfilled' && r.value)).toHaveLength(1)
  })

  it('treats non-string and oversized codes as invalid, never as a crash or a pass', async () => {
    for (const code of [123456, ['123456'], { a: 1 }, true, 'x'.repeat(100000), '１２３４５６', '\u0000', '123456\n']) {
      // a fresh account each time: eight misses on one account would (correctly) hit the lock
      await expect(world().login({ code })).rejects.toBeInstanceOf(InvalidMfaCodeError)
    }
  })

  it('limits code guesses per account: a known password does not buy unlimited tries', async () => {
    const w = world()
    let tried = 0
    let locked = false
    for (let i = 0; i < 30 && !locked; i++) {
      // a fresh IP each time, so only the per-account counter can stop it
      try {
        await w.login({ code: '000000' }, `198.51.100.${i + 1}`)
      } catch (e) {
        if (e instanceof TooManyAttemptsError) locked = true
        else tried++
      }
    }
    expect(locked).toBe(true)
    expect(tried).toBeLessThanOrEqual(LOGIN_LIMITS.email)
    // locked even for the right code now
    await expect(w.login({ code: totpAt(w.secret, NOW.getTime()) }, '192.0.2.99')).rejects.toBeInstanceOf(TooManyAttemptsError)
  })

  it('does not forgive the failure counters until the second factor passed', async () => {
    const w = world()
    // password right, code missing, five times: each is a prompt, not a free password check
    for (let i = 0; i < 4; i++) await expect(w.login()).rejects.toBeInstanceOf(MfaRequiredError)
    await expect(w.login({ code: totpAt(w.secret, NOW.getTime()) })).resolves.toMatchObject({ id: 'u1' })
  })

  it('fails closed when MFA is on but its key or deps are missing, or the secret cannot be read', async () => {
    const noKey = world({ mfaKey: null })
    await expect(noKey.login({ code: totpAt(noKey.secret, NOW.getTime()) })).rejects.toBeInstanceOf(InvalidMfaCodeError)

    const w = world()
    const bare = { ...w.deps, mfa: undefined }
    await expect(
      authorizeCredentials({ email: 'owner@example.com', password: PASSWORD, code: '123456' }, w.req(), bare),
    ).rejects.toBeInstanceOf(InvalidMfaCodeError)

    const other = world()
    other.deps.mfa.key = deriveKey('rotated-secret')!
    await expect(other.login({ code: totpAt(other.secret, NOW.getTime()) })).rejects.toBeInstanceOf(InvalidMfaCodeError)
  })

  it('does not ask a pending enrolment (secret stored, not confirmed) for a code', async () => {
    const w = world({ enabled: true })
    const pending = { ...w.user(), totpEnabledAt: null }
    const out = await authorizeCredentials(
      { email: 'owner@example.com', password: PASSWORD },
      w.req(),
      { ...w.deps, findUser: async () => pending },
    )
    expect(out).toMatchObject({ id: 'u1' })
  })

  it('leaves accounts without MFA exactly as before', async () => {
    const w = world({ enabled: false })
    await expect(w.login()).resolves.toMatchObject({ id: 'u1' })
  })
})
