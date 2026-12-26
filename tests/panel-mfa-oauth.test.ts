import { describe, expect, it } from 'vitest'

import { evaluateOAuthSignIn, type OAuthGateInput } from '@/lib/oauth'
import { decideOAuthSignIn, oauthSignInNeedsMfa, type MfaFlags, type OAuthMfaLookup } from '@/lib/oauth-mfa'

const on: MfaFlags = { id: 'u1', totpEnabledAt: new Date('2026-12-01T00:00:00Z'), totpSecret: 'v1.a.b.c' }
const off: MfaFlags = { id: 'u2', totpEnabledAt: null, totpSecret: null }

/** A user table plus the linked-accounts table. */
function lookup(users: MfaFlags[], emails: Record<string, string>, links: Record<string, string> = {}): OAuthMfaLookup {
  return {
    byEmail: async (e) => users.find((u) => u.id === emails[e]) ?? null,
    byId: async (id) => users.find((u) => u.id === id) ?? null,
    byLink: async (provider, pid) => users.find((u) => u.id === links[`${provider}:${pid}`]) ?? null,
  }
}

describe('oauthSignInNeedsMfa', () => {
  const db = lookup([on, off], { 'a@x.dk': 'u1', 'b@x.dk': 'u2' }, { 'github:77': 'u1', 'google:88': 'u2' })

  it('refuses when the e-mail matches an account with MFA', async () => {
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: 'a@x.dk' })).toBe(true)
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: '  A@X.dk ' })).toBe(true)
  })

  it('refuses when the provider identity is already linked to an account with MFA, whatever e-mail it reports', async () => {
    expect(await oauthSignInNeedsMfa(db, { provider: 'github', providerAccountId: '77', email: 'new@x.dk' })).toBe(true)
    expect(await oauthSignInNeedsMfa(db, { provider: 'github', providerAccountId: '77', email: null })).toBe(true)
  })

  it('refuses when the adapter already resolved a user id with MFA', async () => {
    expect(await oauthSignInNeedsMfa(db, { provider: 'github', userId: 'u1', email: 'other@x.dk' })).toBe(true)
  })

  it('lets accounts without MFA through, and unknown people (the invite gate decides those)', async () => {
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: 'b@x.dk' })).toBe(false)
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', providerAccountId: '88', email: 'b@x.dk' })).toBe(false)
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: 'nobody@x.dk' })).toBe(false)
  })

  it('any one route to an MFA account is enough, even when the others point at a plain one', async () => {
    expect(
      await oauthSignInNeedsMfa(db, { provider: 'google', providerAccountId: '88', userId: 'u2', email: 'a@x.dk' }),
    ).toBe(true)
  })

  it('treats an enabled flag with no secret as MFA on (fail closed)', async () => {
    const broken = lookup([{ id: 'u3', totpEnabledAt: new Date(), totpSecret: null }], { 'c@x.dk': 'u3' })
    expect(await oauthSignInNeedsMfa(broken, { provider: 'google', email: 'c@x.dk' })).toBe(true)
  })

  it('refuses when the lookup itself fails (fail closed)', async () => {
    const dead: OAuthMfaLookup = {
      byEmail: async () => {
        throw new Error('db down')
      },
      byId: async () => null,
      byLink: async () => null,
    }
    await expect(oauthSignInNeedsMfa(dead, { provider: 'google', email: 'a@x.dk' })).resolves.toBe(true)
  })

  it('does not look anything up for empty input', async () => {
    expect(await oauthSignInNeedsMfa(db, { provider: 'google', email: '' })).toBe(false)
  })
})

describe('decideOAuthSignIn: the gate answers first', () => {
  const gateInputs = (over: Partial<OAuthGateInput>): OAuthGateInput => ({
    provider: 'google',
    email: 'victim@x.dk',
    emailVerified: true,
    existingUser: true,
    knownAddressVerified: true,
    pendingInvitation: false,
    ...over,
  })

  // Every way the gate refuses x an account that has MFA on. The answer must be the gate's own code,
  // and the MFA lookup must not even run, so nothing can tell a stranger the account has MFA.
  const refusals: [string, Partial<OAuthGateInput>, string][] = [
    ['provider says the address is unverified', { emailVerified: false }, 'email_unverified'],
    ['no address', { email: null }, 'no_email'],
    ['unknown address (invite only)', { existingUser: false }, 'invite_only'],
    ['GitHub, unreported, panel does not know it verified', { emailVerified: null, knownAddressVerified: false }, 'provider_unverified'],
  ]
  for (const [name, over, code] of refusals) {
    it(`${name}: gate code ${code}, no MFA lookup`, async () => {
      let asked = 0
      const d = await decideOAuthSignIn(evaluateOAuthSignIn(gateInputs(over)), async () => {
        asked += 1
        return true
      })
      expect(d).toEqual({ allow: false, code })
      expect(asked).toBe(0)
    })
  }

  it('an identity the gate lets in is refused with mfa_required only when the account needs a second factor', async () => {
    const gate = evaluateOAuthSignIn(gateInputs({}))
    expect(await decideOAuthSignIn(gate, async () => true)).toEqual({ allow: false, code: 'mfa_required' })
    expect(await decideOAuthSignIn(gate, async () => false)).toMatchObject({ allow: true })
  })

  it('a pending enrolment (Start then Cancel) does not block an allowed identity', async () => {
    const pending = { id: 'u1', totpEnabledAt: null, totpSecret: 'v1.a.b.c' }
    const db: OAuthMfaLookup = { byEmail: async () => pending, byId: async () => pending, byLink: async () => pending }
    const gate = evaluateOAuthSignIn(gateInputs({}))
    const d = await decideOAuthSignIn(gate, () => oauthSignInNeedsMfa(db, { provider: 'google', email: 'victim@x.dk', userId: 'u1' }))
    expect(d).toMatchObject({ allow: true })
  })

  it('a failing MFA lookup refuses an allowed identity (fail closed)', async () => {
    const db: OAuthMfaLookup = {
      byEmail: async () => {
        throw new Error('db down')
      },
      byId: async () => null,
      byLink: async () => null,
    }
    const gate = evaluateOAuthSignIn(gateInputs({}))
    const d = await decideOAuthSignIn(gate, () => oauthSignInNeedsMfa(db, { provider: 'google', email: 'victim@x.dk' }))
    expect(d).toEqual({ allow: false, code: 'mfa_required' })
  })
})
