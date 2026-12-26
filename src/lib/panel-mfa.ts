import { LOGIN_LIMITS, consumeAttempt, throttleKey, type ThrottleStore } from '@/lib/login-throttle'
import { requiresSecondFactor } from '@/lib/mfa-state'
import { checkSecondFactor, type MfaDeps } from '@/lib/credentials-login'
import {
  RECOVERY_CODE_COUNT,
  encryptSecret,
  decryptSecret,
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCode,
  normalizeCode,
  otpauthUri,
  verifyTotp,
} from '@/lib/panel-totp'

/**
 * Managing a panel user's own TOTP: enrol, confirm, disable, new recovery codes
 * (docs/adr/0005-panel-totp-mfa.md).
 *
 * Every function acts on the account id it is given, which the route takes from the session and
 * never from the request. The database is behind `MfaStore`, whose writes are single conditional
 * statements, so the order inside each operation is:
 *
 *   enrol    validate -> throttle -> check password -> save pending secret (no effect on sign-in)
 *   confirm  throttle -> verify a code against the pending secret -> ONE conditional activate that
 *            also stores the recovery hashes. Codes are returned only after it succeeded, so a
 *            failure or a lost race hands out nothing and leaves MFA off.
 *   disable  throttle -> password -> spend a code -> ONE clear. A failed clear leaves MFA on.
 *   regen    throttle -> password -> spend a code -> ONE replace. A failed write keeps the old codes.
 */

export interface MfaAccount {
  id: string
  email: string
  password: string | null
  disabled: boolean
  totpSecret: string | null
  totpEnabledAt: Date | null
  totpLastStep: number | null
  totpRecoveryHashes: string[]
}

export interface MfaStore {
  load(userId: string): Promise<MfaAccount | null>
  /** Store a pending secret. False when MFA is already on (nothing written). */
  savePending(userId: string, encrypted: string): Promise<boolean>
  /** Turn MFA on iff it is off and the stored secret is still `pendingEncrypted`. */
  activate(userId: string, pendingEncrypted: string, step: number, recoveryHashes: string[]): Promise<boolean>
  claimStep: MfaDeps['claimStep']
  consumeRecovery: MfaDeps['consumeRecovery']
  /** Clear secret, flag, step and recovery hashes iff MFA is on. */
  clear(userId: string): Promise<boolean>
  /** Replace the recovery hashes iff MFA is on. */
  replaceRecovery(userId: string, hashes: string[]): Promise<boolean>
}

export interface MfaServiceDeps {
  store: MfaStore
  throttle: ThrottleStore
  /** From the Auth.js secret; null disables enrolment (fail closed). */
  key: Buffer | null
  compare: (password: string, hash: string) => Promise<boolean>
  now?: () => Date
  issuer?: string
}

export interface MfaResult {
  status: number
  body: Record<string, unknown>
}

const MAX_PASSWORD_INPUT = 1024
const fail = (status: number, error: string): MfaResult => ({ status, body: { error } })
const TOO_MANY: MfaResult = fail(429, 'Too many attempts. Try again in up to 15 minutes.')
const NOT_AVAILABLE = fail(403, 'This account is not available.')

const nowOf = (deps: MfaServiceDeps) => (deps.now ?? (() => new Date()))()

function usablePassword(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_PASSWORD_INPUT
}

async function allowed(deps: MfaServiceDeps, userId: string): Promise<boolean> {
  return (await consumeAttempt(deps.throttle, 'mfa', userId, nowOf(deps))).allowed
}

async function forgive(deps: MfaServiceDeps, userId: string): Promise<void> {
  await deps.throttle.remove(throttleKey('mfa', userId))
}

function mfaDeps(deps: MfaServiceDeps): MfaDeps {
  return { key: deps.key, claimStep: deps.store.claimStep, consumeRecovery: deps.store.consumeRecovery }
}

export async function mfaStatus(deps: MfaServiceDeps, userId: string): Promise<MfaResult> {
  const account = await deps.store.load(userId)
  if (!account || account.disabled) return NOT_AVAILABLE
  const enabled = requiresSecondFactor(account)
  return {
    status: 200,
    body: {
      enabled,
      recoveryCodesLeft: enabled ? account.totpRecoveryHashes.length : 0,
      canEnrol: Boolean(account.password),
    },
  }
}

export async function startEnrolment(deps: MfaServiceDeps, userId: string, password: unknown): Promise<MfaResult> {
  if (!usablePassword(password)) return fail(400, 'Enter your current password.')
  if (!deps.key) return fail(503, 'Two-factor sign-in needs AUTH_SECRET to be set on the panel.')

  const account = await deps.store.load(userId)
  if (!account || account.disabled) return NOT_AVAILABLE
  if (!account.password) {
    return fail(400, 'This account signs in with Google or GitHub and has no password, so it cannot use a second factor here.')
  }
  if (account.totpEnabledAt) return fail(409, 'Two-factor sign-in is already on.')

  if (!(await allowed(deps, userId))) return TOO_MANY
  if (!(await deps.compare(password, account.password))) return fail(400, 'That password is not right.')

  const secret = generateSecret()
  if (!(await deps.store.savePending(userId, encryptSecret(secret, deps.key)))) {
    return fail(409, 'Two-factor sign-in is already on.')
  }
  return {
    status: 200,
    body: { secret, uri: otpauthUri(account.email, secret, deps.issuer ?? 'Supabase Multitenant') },
  }
}

export async function confirmEnrolment(deps: MfaServiceDeps, userId: string, code: unknown): Promise<MfaResult> {
  if (!deps.key) return fail(503, 'Two-factor sign-in needs AUTH_SECRET to be set on the panel.')
  const account = await deps.store.load(userId)
  if (!account || account.disabled) return NOT_AVAILABLE
  if (account.totpEnabledAt) return fail(409, 'Two-factor sign-in is already on.')

  if (!(await allowed(deps, userId))) return TOO_MANY
  const pending = account.totpSecret
  const secret = pending ? decryptSecret(pending, deps.key) : null
  if (!pending || !secret) return fail(400, 'Start setup first, then enter a code from your app.')
  const step = normalizeCode(code) ? verifyTotp(secret, code, nowOf(deps).getTime(), null) : null
  if (step === null) return fail(400, 'That code is not right. Check the app and try the next one.')

  const codes = generateRecoveryCodes(RECOVERY_CODE_COUNT)
  const hashes = codes.map((c) => hashRecoveryCode(c, deps.key as Buffer))
  if (!(await deps.store.activate(userId, pending, step, hashes))) {
    return fail(409, 'Setup changed while you were confirming. Start again.')
  }
  await forgive(deps, userId)
  return { status: 200, body: { enabled: true, recoveryCodes: codes } }
}

/** Password + a TOTP/recovery code: what disabling and regenerating both require. */
async function reauthenticate(
  deps: MfaServiceDeps,
  userId: string,
  password: unknown,
  code: unknown,
): Promise<{ ok: false; result: MfaResult } | { ok: true }> {
  if (!usablePassword(password) || code === undefined || code === null || code === '') {
    return { ok: false, result: fail(400, 'Enter your current password and a code.') }
  }
  const account = await deps.store.load(userId)
  if (!account || account.disabled) return { ok: false, result: NOT_AVAILABLE }
  if (!account.totpEnabledAt || !account.totpSecret) {
    return { ok: false, result: fail(409, 'Two-factor sign-in is not on.') }
  }
  if (!account.password) return { ok: false, result: fail(400, 'This account has no password.') }

  if (!(await allowed(deps, userId))) return { ok: false, result: TOO_MANY }
  if (!(await deps.compare(password, account.password))) {
    return { ok: false, result: fail(400, 'That password or code is not right.') }
  }
  if (!(await checkSecondFactor(account, code, nowOf(deps), mfaDeps(deps)))) {
    return { ok: false, result: fail(400, 'That password or code is not right.') }
  }
  return { ok: true }
}

export async function disableMfa(
  deps: MfaServiceDeps,
  userId: string,
  password: unknown,
  code: unknown,
): Promise<MfaResult> {
  const auth = await reauthenticate(deps, userId, password, code)
  if (!auth.ok) return auth.result
  if (!(await deps.store.clear(userId))) return fail(409, 'Two-factor sign-in is not on.')
  await forgive(deps, userId)
  return { status: 200, body: { enabled: false } }
}

export async function regenerateRecoveryCodes(
  deps: MfaServiceDeps,
  userId: string,
  password: unknown,
  code: unknown,
): Promise<MfaResult> {
  const auth = await reauthenticate(deps, userId, password, code)
  if (!auth.ok) return auth.result
  const key = deps.key as Buffer // reauthenticate only succeeds with a key (checkSecondFactor needs it)
  const codes = generateRecoveryCodes(RECOVERY_CODE_COUNT)
  if (!(await deps.store.replaceRecovery(userId, codes.map((c) => hashRecoveryCode(c, key))))) {
    return fail(409, 'Two-factor sign-in is not on.')
  }
  await forgive(deps, userId)
  return { status: 200, body: { recoveryCodes: codes } }
}

export { LOGIN_LIMITS }
