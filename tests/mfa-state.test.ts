import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it } from 'vitest'

import { authorizeCredentials, InvalidMfaCodeError, MfaRequiredError, type LoginUser } from '@/lib/credentials-login'
import { mfaState, requiresSecondFactor, type MfaState } from '@/lib/mfa-state'
import { oauthSignInNeedsMfa, type MfaFlags, type OAuthMfaLookup } from '@/lib/oauth-mfa'
import { mfaStatus, type MfaAccount, type MfaServiceDeps } from '@/lib/panel-mfa'
import { deriveKey, encryptSecret, generateSecret } from '@/lib/panel-totp'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

// States x readers. Every reader of the TOTP columns must give the answer in this table.
const AT = new Date('2026-12-01T00:00:00Z')
const SECRET = 'v1.a.b.c'
const CASES: { name: string; at: Date | null; secret: string | null; state: MfaState; required: boolean }[] = [
  { name: 'off', at: null, secret: null, state: 'off', required: false },
  { name: 'pending enrolment', at: null, secret: SECRET, state: 'pending', required: false },
  { name: 'on', at: AT, secret: SECRET, state: 'on', required: true },
  { name: 'enabled without a secret', at: AT, secret: null, state: 'inconsistent', required: true },
]

const PASSWORD = 'correct horse battery'
const NOW = new Date('2026-12-26T10:00:15Z')
const key = deriveKey('throwaway-auth-secret-for-tests')!
let hash: string
beforeAll(async () => {
  hash = await bcrypt.hash(PASSWORD, 4)
})

describe('MFA state x reader table', () => {
  it('the predicate itself, including a missing user', () => {
    expect(mfaState(null)).toBe('off')
    expect(mfaState(undefined)).toBe('off')
    expect(requiresSecondFactor(null)).toBe(false)
    for (const c of CASES) {
      expect(mfaState({ totpEnabledAt: c.at, totpSecret: c.secret }), c.name).toBe(c.state)
      expect(requiresSecondFactor({ totpEnabledAt: c.at, totpSecret: c.secret }), c.name).toBe(c.required)
    }
    // an empty string is not a secret
    expect(mfaState({ totpEnabledAt: null, totpSecret: '' })).toBe('off')
  })

  for (const c of CASES) {
    describe(c.name, () => {
      it('OAuth sign-in: refused only when a second factor is required (any of the 3 lookups)', async () => {
        const flags: MfaFlags = { id: 'u1', totpEnabledAt: c.at, totpSecret: c.secret }
        const db: OAuthMfaLookup = {
          byEmail: async () => flags,
          byId: async () => flags,
          byLink: async () => flags,
        }
        expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: 'a@x.dk' }), 'email').toBe(c.required)
        expect(await oauthSignInNeedsMfa(db, { provider: 'google', userId: 'u1' }), 'id').toBe(c.required)
        expect(await oauthSignInNeedsMfa(db, { provider: 'google', providerAccountId: '1' }), 'link').toBe(c.required)
      })

      it('password sign-in: asks for a code only when required, never lets an inconsistent row through', async () => {
        const user: LoginUser = {
          id: 'u1',
          email: 'owner@example.com',
          name: null,
          image: null,
          role: 'owner',
          password: hash,
          disabled: false,
          totpSecret: c.secret === null ? null : encryptSecret(generateSecret(), key),
          totpEnabledAt: c.at,
          totpLastStep: null,
          totpRecoveryHashes: [],
        }
        const mem = createMemoryThrottleStore()
        const run = (extra: Record<string, unknown> = {}) =>
          authorizeCredentials(
            { email: 'owner@example.com', password: PASSWORD, ...extra },
            { headers: new Headers({ 'x-forwarded-for': '203.0.113.7' }) },
            {
              store: mem.store,
              findUser: async () => user,
              compare: (p, h) => bcrypt.compare(p, h),
              now: () => NOW,
              dummyHash: hash,
              mfa: { key, claimStep: async () => true, consumeRecovery: async () => true },
            },
          )
        if (!c.required) {
          await expect(run()).resolves.toMatchObject({ id: 'u1' })
        } else if (c.state === 'on') {
          await expect(run()).rejects.toBeInstanceOf(MfaRequiredError)
        } else {
          // inconsistent: no code can pass
          await expect(run({ code: '123456' })).rejects.toBeInstanceOf(InvalidMfaCodeError)
        }
      })

      it('account page status: "enabled" matches what sign-in requires', async () => {
        const acct: MfaAccount = {
          id: 'u1',
          email: 'owner@example.com',
          password: hash,
          disabled: false,
          totpSecret: c.secret,
          totpEnabledAt: c.at,
          totpLastStep: null,
          totpRecoveryHashes: ['h'],
        }
        const deps = { store: { load: async () => acct } } as unknown as MfaServiceDeps
        const res = await mfaStatus(deps, 'u1')
        expect(res.body.enabled, c.name).toBe(c.required)
      })
    })
  }
})
