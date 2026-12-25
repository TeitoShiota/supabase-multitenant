/**
 * Password policy, kept in one place so every entry point (register, reset, change) agrees.
 * No server-only imports here: the register page runs the same check in the browser.
 */

export const MIN_PASSWORD_LENGTH = 8

/**
 * bcrypt only reads the first 72 BYTES of its input and silently ignores the rest. A longer password
 * would look stronger than it is and "work" with any suffix, so it is refused instead. This is bytes,
 * not characters: æ/ø/å take two, an emoji four.
 */
export const MAX_PASSWORD_BYTES = 72

export interface PasswordCheck {
  ok: boolean
  reason?: string
}

export function validateNewPassword(password: unknown): PasswordCheck {
  if (typeof password !== 'string' || password.length === 0) {
    return { ok: false, reason: 'A password is required.' }
  }
  if (password.trim().length === 0) {
    return { ok: false, reason: 'A password cannot be only whitespace.' }
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return {
      ok: false,
      reason: `The password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
    }
  }
  // Cheap guard first: UTF-8 never shrinks, so more characters than bytes allowed is too long.
  if (
    password.length > MAX_PASSWORD_BYTES ||
    new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES
  ) {
    return {
      ok: false,
      reason: `The password must be at most ${MAX_PASSWORD_BYTES} bytes (æ, ø and å count as 2 each).`,
    }
  }
  return { ok: true }
}
