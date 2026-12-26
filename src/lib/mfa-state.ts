/**
 * The one place that says what a user row's TOTP columns mean (docs/adr/0005-panel-totp-mfa.md).
 * Sign-in, OAuth sign-in and the account page all ask here, so they cannot disagree.
 *
 *   totpEnabledAt  totpSecret  state          second factor required to sign in?
 *   null           null        off            no
 *   null           set         pending        no  (Start was pressed, no code confirmed yet)
 *   set            set         on             yes
 *   set            null        inconsistent   yes, and it can never pass (fail closed, never "no MFA")
 */
export interface MfaColumns {
  totpEnabledAt?: Date | null
  totpSecret?: string | null
}

export type MfaState = 'off' | 'pending' | 'on' | 'inconsistent'

export function mfaState(user: MfaColumns | null | undefined): MfaState {
  if (!user) return 'off'
  const enabled = Boolean(user.totpEnabledAt)
  const secret = Boolean(user.totpSecret)
  if (enabled) return secret ? 'on' : 'inconsistent'
  return secret ? 'pending' : 'off'
}

/** True when signing in to this account needs a second factor. A pending enrolment never does. */
export function requiresSecondFactor(user: MfaColumns | null | undefined): boolean {
  const state = mfaState(user)
  return state === 'on' || state === 'inconsistent'
}
