/**
 * OAuth and MFA (docs/adr/0005-panel-totp-mfa.md).
 *
 * Google and GitHub cannot be asked for our second factor, so a sign-in through them that lands on
 * an account with MFA on would walk around it. Such a sign-in is refused; the person uses the
 * password and code instead. "Lands on" is judged on every way Auth.js can resolve the account:
 * the e-mail the provider reports, an identity already linked to an account, and the user id the
 * adapter already resolved. Any one of them reaching an MFA account is enough. A failing lookup
 * refuses too.
 */
import { requiresSecondFactor } from '@/lib/mfa-state'
import type { OAuthGateResult } from '@/lib/oauth'

export interface MfaFlags {
  id: string
  totpEnabledAt: Date | null
  totpSecret: string | null
}

export interface OAuthMfaLookup {
  byEmail(email: string): Promise<MfaFlags | null>
  byId(userId: string): Promise<MfaFlags | null>
  byLink(provider: string, providerAccountId: string): Promise<MfaFlags | null>
}

export interface OAuthIdentity {
  provider: string
  email?: string | null
  providerAccountId?: string | null
  userId?: string | null
}

// One predicate for every reader (src/lib/mfa-state.ts): an enabled flag counts even with no
// secret, a pending enrolment (secret, never confirmed) does not.
const hasMfa = (u: MfaFlags | null) => requiresSecondFactor(u)

export async function oauthSignInNeedsMfa(db: OAuthMfaLookup, who: OAuthIdentity): Promise<boolean> {
  try {
    const email = typeof who.email === 'string' ? who.email.trim().toLowerCase() : ''
    const checks: Promise<MfaFlags | null>[] = []
    if (email) checks.push(db.byEmail(email))
    if (who.providerAccountId) checks.push(db.byLink(who.provider, String(who.providerAccountId)))
    if (who.userId) checks.push(db.byId(who.userId))
    return (await Promise.all(checks)).some(hasMfa)
  } catch {
    return true
  }
}

export type OAuthDecision = { allow: true; reason: string } | { allow: false; code: string }

/**
 * The invite-only gate first, the MFA refusal only for an identity the gate lets in. Asked the other
 * way round, anyone could claim a victim's address with an unverified provider account and learn
 * from `mfa_required` that the account exists and has two-factor on (ADR-0005). The MFA lookup is a
 * callback so it does not even run for an identity the gate refuses.
 */
export async function decideOAuthSignIn(
  gate: OAuthGateResult,
  needsMfa: () => Promise<boolean>,
): Promise<OAuthDecision> {
  if (!gate.allow) return { allow: false, code: gate.code }
  if (await needsMfa()) return { allow: false, code: 'mfa_required' }
  return { allow: true, reason: gate.reason }
}
