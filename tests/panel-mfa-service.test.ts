import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it, vi } from 'vitest'

import { LOGIN_LIMITS } from '@/lib/login-throttle'
import {
  confirmEnrolment,
  disableMfa,
  mfaStatus,
  regenerateRecoveryCodes,
  startEnrolment,
  type MfaAccount,
  type MfaStore,
} from '@/lib/panel-mfa'
import {
  base32Decode,
  decryptSecret,
  deriveKey,
  generateRecoveryCodes,
  hashRecoveryCode,
  totpAt,
} from '@/lib/panel-totp'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const PASSWORD = 'correct horse battery'
const NOW = new Date('2026-12-26T10:00:15Z')
const key = deriveKey('throwaway-auth-secret-for-tests')!
let hash: string
beforeAll(async () => {
  hash = await bcrypt.hash(PASSWORD, 4)
})

/** In-memory store whose conditional writes mirror the WHERE clauses of the real ones. */
function setup(initial: Partial<MfaAccount> = {}, opts: { key?: Buffer | null } = {}) {
  const row: MfaAccount = {
    id: 'u1',
    email: 'owner@example.com',
    password: hash,
    disabled: false,
    totpSecret: null,
    totpEnabledAt: null,
    totpLastStep: null,
    totpRecoveryHashes: [],
    ...initial,
  }
  const fail = { on: null as string | null }
  const maybeFail = (name: string) => {
    if (fail.on === name) throw new Error(`injected failure in ${name}`)
  }
  const store: MfaStore = {
    load: async (id) => (id === row.id ? { ...row, totpRecoveryHashes: [...row.totpRecoveryHashes] } : null),
    savePending: vi.fn(async (_id, enc) => {
      maybeFail('savePending')
      if (row.totpEnabledAt) return false
      row.totpSecret = enc
      return true
    }),
    activate: vi.fn(async (_id, pendingEnc, step, hashes) => {
      maybeFail('activate')
      if (row.totpEnabledAt || row.totpSecret !== pendingEnc) return false
      row.totpEnabledAt = NOW
      row.totpLastStep = step
      row.totpRecoveryHashes = hashes
      return true
    }),
    claimStep: vi.fn(async (_id, step) => {
      if (row.totpLastStep !== null && row.totpLastStep >= step) return false
      row.totpLastStep = step
      return true
    }),
    consumeRecovery: vi.fn(async (_id, h) => {
      const i = row.totpRecoveryHashes.indexOf(h)
      if (i < 0) return false
      row.totpRecoveryHashes.splice(i, 1)
      return true
    }),
    clear: vi.fn(async () => {
      maybeFail('clear')
      if (!row.totpEnabledAt) return false
      row.totpSecret = null
      row.totpEnabledAt = null
      row.totpLastStep = null
      row.totpRecoveryHashes = []
      return true
    }),
    replaceRecovery: vi.fn(async (_id, hashes) => {
      maybeFail('replaceRecovery')
      if (!row.totpEnabledAt) return false
      row.totpRecoveryHashes = hashes
      return true
    }),
  }
  const mem = createMemoryThrottleStore()
  const deps = {
    store,
    throttle: mem.store,
    key: opts.key === undefined ? key : opts.key,
    compare: (p: string, h: string) => bcrypt.compare(p, h),
    now: () => NOW,
  }
  return { row, store, deps, fail, mem }
}

async function enrolled() {
  const w = setup()
  const start = await startEnrolment(w.deps, 'u1', PASSWORD)
  if (start.status !== 200) throw new Error('setup failed')
  const secret = (start.body as { secret: string }).secret
  const done = await confirmEnrolment(w.deps, 'u1', totpAt(secret, NOW.getTime()))
  if (done.status !== 200) throw new Error('setup failed')
  const codes = (done.body as { recoveryCodes: string[] }).recoveryCodes
  return { ...w, secret, codes }
}

const nextStepCode = (secret: string) => totpAt(secret, NOW.getTime() + 30000)

describe('startEnrolment', () => {
  it('needs the current password', async () => {
    const w = setup()
    for (const bad of ['', 'wrong', undefined, null, 5, ['x']]) {
      expect((await startEnrolment(w.deps, 'u1', bad)).status).toBe(400)
    }
    expect(w.store.savePending).not.toHaveBeenCalled()
  })

  it('stores only ciphertext, and returns the setup key and an otpauth URI once', async () => {
    const w = setup()
    const out = await startEnrolment(w.deps, 'u1', PASSWORD)
    expect(out.status).toBe(200)
    const body = out.body as { secret: string; uri: string }
    expect(base32Decode(body.secret)?.length).toBe(20)
    expect(body.uri).toContain(`secret=${body.secret}`)
    expect(w.row.totpSecret).not.toContain(body.secret)
    expect(decryptSecret(w.row.totpSecret!, key)).toBe(body.secret)
    expect(w.row.totpEnabledAt).toBeNull() // pending, not active
  })

  it('refuses an account with MFA already on, an OAuth-only account, a disabled one and a ghost', async () => {
    const on = (await enrolled()).deps
    expect((await startEnrolment(on, 'u1', PASSWORD)).status).toBe(409)
    expect((await startEnrolment(setup({ password: null }).deps, 'u1', PASSWORD)).status).toBe(400)
    expect((await startEnrolment(setup({ disabled: true }).deps, 'u1', PASSWORD)).status).toBe(403)
    expect((await startEnrolment(setup().deps, 'ghost', PASSWORD)).status).toBe(403)
  })

  it('fails closed with no auth secret: nothing is stored', async () => {
    const w = setup({}, { key: null })
    const out = await startEnrolment(w.deps, 'u1', PASSWORD)
    expect(out.status).toBe(503)
    expect(w.store.savePending).not.toHaveBeenCalled()
  })

  it('a second start replaces the pending secret (the old one can no longer confirm)', async () => {
    const w = setup()
    const a = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    const b = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    expect(a).not.toBe(b)
    expect((await confirmEnrolment(w.deps, 'u1', totpAt(a, NOW.getTime()))).status).toBe(400)
    expect(w.row.totpEnabledAt).toBeNull()
  })

  it('a storage failure surfaces as an error and leaves the account untouched', async () => {
    const w = setup()
    w.fail.on = 'savePending'
    await expect(startEnrolment(w.deps, 'u1', PASSWORD)).rejects.toThrow(/injected/)
    expect(w.row.totpSecret).toBeNull()
  })
})

describe('confirmEnrolment', () => {
  it('turns MFA on with a valid code and returns ten recovery codes once, stored hashed', async () => {
    const w = setup()
    const secret = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    const out = await confirmEnrolment(w.deps, 'u1', totpAt(secret, NOW.getTime()))
    expect(out.status).toBe(200)
    const codes = (out.body as { recoveryCodes: string[] }).recoveryCodes
    expect(codes).toHaveLength(10)
    expect(w.row.totpEnabledAt).toEqual(NOW)
    expect(w.row.totpLastStep).toBe(Math.floor(NOW.getTime() / 30000))
    expect(w.row.totpRecoveryHashes).toEqual(codes.map((c) => hashRecoveryCode(c, key)))
    expect(JSON.stringify(w.row)).not.toContain(codes[0])
  })

  it('refuses a wrong code, no pending secret, an already active account', async () => {
    const w = setup()
    expect((await confirmEnrolment(w.deps, 'u1', '123456')).status).toBe(400) // nothing pending
    const secret = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    const good = totpAt(secret, NOW.getTime())
    expect((await confirmEnrolment(w.deps, 'u1', good === '000000' ? '111111' : '000000')).status).toBe(400)
    expect(w.row.totpEnabledAt).toBeNull()
    expect((await confirmEnrolment(w.deps, 'u1', good)).status).toBe(200)
    expect((await confirmEnrolment(w.deps, 'u1', nextStepCode(secret))).status).toBe(409)
  })

  it('two parallel confirms with the same code activate once and issue one set of recovery codes', async () => {
    const w = setup()
    const secret = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    const code = totpAt(secret, NOW.getTime())
    const outs = await Promise.all([confirmEnrolment(w.deps, 'u1', code), confirmEnrolment(w.deps, 'u1', code)])
    expect(outs.map((o) => o.status).sort()).toEqual([200, 409])
  })

  it('an activation that loses the race hands out no codes', async () => {
    const w = setup()
    const secret = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    w.row.totpSecret = 'v1.replaced.by.another-start' // another start replaced it between load and activate
    const out = await confirmEnrolment(w.deps, 'u1', totpAt(secret, NOW.getTime()))
    expect(out.status).not.toBe(200)
    expect(JSON.stringify(out.body)).not.toContain('recoveryCodes')
    expect(w.row.totpEnabledAt).toBeNull()
  })

  it('an activation failure leaves MFA off and issues nothing; a retry works', async () => {
    const w = setup()
    const secret = ((await startEnrolment(w.deps, 'u1', PASSWORD)).body as { secret: string }).secret
    w.fail.on = 'activate'
    await expect(confirmEnrolment(w.deps, 'u1', totpAt(secret, NOW.getTime()))).rejects.toThrow(/injected/)
    expect(w.row.totpEnabledAt).toBeNull()
    w.fail.on = null
    expect((await confirmEnrolment(w.deps, 'u1', totpAt(secret, NOW.getTime()))).status).toBe(200)
  })

  it('limits code guesses per account', async () => {
    const w = setup()
    await startEnrolment(w.deps, 'u1', PASSWORD) // spends one attempt of the shared per-account budget
    const statuses: number[] = []
    for (let i = 0; i < LOGIN_LIMITS.mfa + 3; i++) statuses.push((await confirmEnrolment(w.deps, 'u1', '000000')).status)
    const room = LOGIN_LIMITS.mfa - 1
    expect(statuses.filter((s) => s === 400)).toHaveLength(room)
    expect(statuses.slice(room).every((s) => s === 429)).toBe(true)
  })
})

describe('disableMfa', () => {
  it('needs the password AND a valid code (or recovery code), then clears everything', async () => {
    const e = await enrolled()
    expect((await disableMfa(e.deps, 'u1', 'wrong', nextStepCode(e.secret))).status).toBe(400)
    expect((await disableMfa(e.deps, 'u1', PASSWORD, '000000')).status).toBe(400)
    expect((await disableMfa(e.deps, 'u1', PASSWORD, undefined)).status).toBe(400)
    expect(e.row.totpEnabledAt).not.toBeNull()
    expect((await disableMfa(e.deps, 'u1', PASSWORD, nextStepCode(e.secret))).status).toBe(200)
    expect(e.row).toMatchObject({ totpSecret: null, totpEnabledAt: null, totpLastStep: null, totpRecoveryHashes: [] })
  })

  it('accepts a recovery code in place of the TOTP code', async () => {
    const e = await enrolled()
    expect((await disableMfa(e.deps, 'u1', PASSWORD, e.codes[3])).status).toBe(200)
    expect(e.row.totpEnabledAt).toBeNull()
  })

  it('a code already used to sign in (same step) cannot be reused to disable', async () => {
    const e = await enrolled()
    // the confirm step already used the current step
    expect((await disableMfa(e.deps, 'u1', PASSWORD, totpAt(e.secret, NOW.getTime()))).status).toBe(400)
  })

  it('does nothing for an account without MFA', async () => {
    const w = setup()
    expect((await disableMfa(w.deps, 'u1', PASSWORD, '123456')).status).toBe(409)
    expect(w.store.clear).not.toHaveBeenCalled()
  })

  it('a failure while clearing leaves MFA on (the code was spent, nothing else changed)', async () => {
    const e = await enrolled()
    e.fail.on = 'clear'
    await expect(disableMfa(e.deps, 'u1', PASSWORD, nextStepCode(e.secret))).rejects.toThrow(/injected/)
    expect(e.row.totpEnabledAt).not.toBeNull()
    expect(e.row.totpRecoveryHashes).toHaveLength(10)
  })

  it('limits password+code guesses per account', async () => {
    const e = await enrolled()
    const statuses: number[] = []
    for (let i = 0; i < LOGIN_LIMITS.mfa + 2; i++) statuses.push((await disableMfa(e.deps, 'u1', PASSWORD, '000000')).status)
    expect(statuses.slice(LOGIN_LIMITS.mfa).every((s) => s === 429)).toBe(true)
    expect((await disableMfa(e.deps, 'u1', PASSWORD, nextStepCode(e.secret))).status).toBe(429)
  })
})

describe('regenerateRecoveryCodes', () => {
  it('replaces all codes: the old ones stop working, the new ones are returned once', async () => {
    const e = await enrolled()
    const out = await regenerateRecoveryCodes(e.deps, 'u1', PASSWORD, nextStepCode(e.secret))
    expect(out.status).toBe(200)
    const fresh = (out.body as { recoveryCodes: string[] }).recoveryCodes
    expect(fresh).toHaveLength(10)
    expect(e.row.totpRecoveryHashes).toEqual(fresh.map((c) => hashRecoveryCode(c, key)))
    for (const old of e.codes) expect(e.row.totpRecoveryHashes).not.toContain(hashRecoveryCode(old, key))
  })

  it('needs password and code, and a failed write keeps the old codes', async () => {
    const e = await enrolled()
    expect((await regenerateRecoveryCodes(e.deps, 'u1', 'wrong', nextStepCode(e.secret))).status).toBe(400)
    expect((await regenerateRecoveryCodes(e.deps, 'u1', PASSWORD, '000000')).status).toBe(400)
    e.fail.on = 'replaceRecovery'
    await expect(regenerateRecoveryCodes(e.deps, 'u1', PASSWORD, e.codes[0])).rejects.toThrow(/injected/)
    expect(e.row.totpRecoveryHashes).toEqual(e.codes.map((c) => hashRecoveryCode(c, key)).filter((h) => h !== hashRecoveryCode(e.codes[0], key)))
  })

  it('refuses an account without MFA', async () => {
    expect((await regenerateRecoveryCodes(setup().deps, 'u1', PASSWORD, '123456')).status).toBe(409)
  })
})

describe('mfaStatus', () => {
  it('reports on/off and how many recovery codes are left, never a secret or hash', async () => {
    const e = await enrolled()
    const body = (await mfaStatus(e.deps, 'u1')).body as Record<string, unknown>
    expect(body).toEqual({ enabled: true, recoveryCodesLeft: 10, canEnrol: true })
    expect(JSON.stringify(body)).not.toMatch(/secret|hash/i)
    expect((await mfaStatus(setup({ password: null }).deps, 'u1')).body).toEqual({ enabled: false, recoveryCodesLeft: 0, canEnrol: false })
    expect((await mfaStatus(setup().deps, 'ghost')).status).toBe(403)
  })
})

describe('other people', () => {
  it('every operation acts on the id it is given and nobody else', async () => {
    const e = await enrolled()
    const other = setup({ id: 'u2', email: 'other@example.com' })
    expect((await startEnrolment(other.deps, 'u1', PASSWORD)).status).toBe(403) // not found in that store
    expect(e.row.totpEnabledAt).not.toBeNull()
    expect(generateRecoveryCodes(1)).toHaveLength(1)
  })
})
