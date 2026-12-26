// From @auth/core directly: next-auth re-exports this same class, but importing next-auth pulls in
// next/server, which the unit tests cannot resolve.
import { CredentialsSignin } from '@auth/core/errors'
import { LOGIN_LIMITS, clientIp, consumeAttempt, throttleKey, type ThrottleStore } from '@/lib/login-throttle'
import { mfaState } from '@/lib/mfa-state'
import { decryptSecret, hashRecoveryCode, normalizeRecoveryCode, verifyTotp } from '@/lib/panel-totp'

/**
 * The credentials sign-in, with its dependencies passed in so it can be tested without a database
 * (src/auth.ts wires the real ones).
 */

/** What the sign-in page looks for in the redirect/`signIn()` result to show the lockout message. */
export class TooManyAttemptsError extends CredentialsSignin {
  code = 'too_many_attempts'
}

/** The password was right and the account has MFA, but no code came with it: the page asks for one. */
export class MfaRequiredError extends CredentialsSignin {
  code = 'mfa_required'
}

/** The code was wrong, spent, malformed or could not be checked. One answer for all of them. */
export class InvalidMfaCodeError extends CredentialsSignin {
  code = 'invalid_mfa_code'
}

export interface LoginUser {
  id: string
  email: string
  name: string | null
  image: string | null
  role: string
  password: string | null
  disabled: boolean
  totpSecret?: string | null
  totpEnabledAt?: Date | null
  totpLastStep?: number | null
  totpRecoveryHashes?: string[]
}

/**
 * What the second factor needs from the outside. `claimStep` and `consumeRecovery` must each be ONE
 * conditional statement that reports whether it changed a row, so parallel requests with the same
 * code cannot both pass (see docs/adr/0005-panel-totp-mfa.md).
 */
export interface MfaDeps {
  /** Key the secret and recovery hashes were made with; null when no auth secret is configured. */
  key: Buffer | null
  /** `UPDATE users SET totp_last_step = step WHERE id AND (totp_last_step IS NULL OR totp_last_step < step)`. */
  claimStep: (userId: string, step: number) => Promise<boolean>
  /** `UPDATE users SET totp_recovery_hashes = array_remove(...) WHERE id AND hash = ANY(...)`. */
  consumeRecovery: (userId: string, hash: string) => Promise<boolean>
}

export interface CredentialsDeps {
  store: ThrottleStore
  findUser: (email: string) => Promise<LoginUser | null>
  compare: (password: string, hash: string) => Promise<boolean>
  mfa?: MfaDeps
  now?: () => Date
  /** Returns [0,1); injectable so the housekeeping purge is testable. */
  random?: () => number
  /** Hash compared against when the address is unknown; defaults to a lazily made cost-12 hash. */
  dummyHash?: string
}

const MAX_EMAIL_LENGTH = 254
// Anything past 72 bytes is ignored by bcrypt anyway; this only stops a megabyte body being copied around.
const MAX_PASSWORD_INPUT = 1024
const PURGE_ONE_IN = 100

/** A real bcrypt hash to compare against when there is nothing to compare, so unknown users cost the same time. */
let dummyHash: Promise<string> | null = null
async function getDummyHash(): Promise<string> {
  dummyHash ??= import('bcryptjs').then((b) => b.default.hash('not-a-real-password', 12))
  return dummyHash
}

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (!email || email.length > MAX_EMAIL_LENGTH) return null
  if (/[\u0000-\u001f\u007f]/.test(email)) return null
  return email
}

export async function authorizeCredentials(
  credentials: Partial<Record<'email' | 'password' | 'code', unknown>> | undefined,
  request: { headers: Headers } | undefined,
  deps: CredentialsDeps,
) {
  const email = normalizeEmail(credentials?.email)
  const rawPassword = credentials?.password
  if (!email || typeof rawPassword !== 'string' || rawPassword.length === 0) return null

  const now = (deps.now ?? (() => new Date()))()
  const ip = request ? clientIp(request.headers) : null

  // The IP is counted first. If it is already blocked the email counter is left alone, so someone
  // who is locked out cannot keep adding failures to a victim's account.
  if (ip) {
    const byIp = await consumeAttempt(deps.store, 'ip', ip, now)
    if (!byIp.allowed) throw new TooManyAttemptsError()
  }
  const byEmail = await consumeAttempt(deps.store, 'email', email, now)
  if (!byEmail.allowed) throw new TooManyAttemptsError()

  if ((deps.random ?? Math.random)() < 1 / PURGE_ONE_IN) {
    void deps.store.purgeExpired(now, LOGIN_LIMITS.windowMs).catch(() => {})
  }

  const user = await deps.findUser(email)
  const hash = user?.password || deps.dummyHash || (await getDummyHash())
  const passwordOk = rawPassword.length <= MAX_PASSWORD_INPUT && (await deps.compare(rawPassword, hash))
  if (!user || !user.password || user.disabled || !passwordOk) return null

  // Second factor. Only reached with the right password, so a wrong password never learns whether
  // the account has MFA. Nothing is forgiven below until it has passed: the e-mail counter keeps
  // counting every prompt and every guess, which is what limits code guessing to 5 per window.
  const mfa = mfaState(user)
  if (mfa === 'on') {
    const given = credentials?.code
    if (given === undefined || given === null || given === '') throw new MfaRequiredError()
    if (!(await checkSecondFactor(user, given, now, deps.mfa))) throw new InvalidMfaCodeError()
  } else if (mfa === 'inconsistent') {
    // Enabled with no secret to check against: an inconsistent row must not become "no MFA".
    throw new InvalidMfaCodeError()
  }

  // Success: the owner's failures are forgiven, and this attempt does not eat the IP's budget, so
  // signing in to your own account never buys an attacker nor costs an office anything.
  await deps.store.remove(throttleKey('email', email))
  if (ip) await deps.store.refund(throttleKey('ip', ip))

  return { id: user.id, email: user.email, name: user.name, image: user.image, role: user.role }
}

/**
 * A TOTP code or a recovery code. Fails closed: no key, no deps, a secret that cannot be decrypted
 * and malformed input are all "no". The two spend-once statements are the last thing that runs, so
 * a code is only consumed when everything else about it was valid.
 */
export async function checkSecondFactor(
  user: Pick<LoginUser, 'id' | 'totpSecret' | 'totpLastStep' | 'totpRecoveryHashes'>,
  given: unknown,
  now: Date,
  mfa: MfaDeps | undefined,
): Promise<boolean> {
  if (!mfa || !mfa.key || !user.totpSecret) return false

  const recovery = normalizeRecoveryCode(given)
  if (recovery) {
    const hash = hashRecoveryCode(recovery, mfa.key)
    if (!(user.totpRecoveryHashes ?? []).includes(hash)) return false
    return mfa.consumeRecovery(user.id, hash)
  }

  const secret = decryptSecret(user.totpSecret, mfa.key)
  if (!secret) return false
  const step = verifyTotp(secret, given, now.getTime(), user.totpLastStep ?? null)
  if (step === null) return false
  return mfa.claimStep(user.id, step)
}
