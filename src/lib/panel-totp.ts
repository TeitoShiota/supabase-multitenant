import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, randomInt, timingSafeEqual } from 'node:crypto'

/**
 * TOTP (RFC 6238) for panel users, over `node:crypto` only. See docs/adr/0005-panel-totp-mfa.md.
 *
 * Pure functions: nothing here touches the database or the clock on its own, so every rule
 * (window, replay, encoding, encryption) is testable with fixed inputs.
 */

export const TOTP_DIGITS = 6
export const TOTP_PERIOD_S = 30
/** Steps accepted either side of the current one: tolerates clock drift of one period. */
export const TOTP_WINDOW = 1
export const RECOVERY_CODE_COUNT = 10

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function base32Encode(buf: Buffer): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of buf) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31]
  return out
}

/** Decode RFC 4648 base32. Case, spaces and `=` padding are tolerated; anything else is refused. */
export function base32Decode(input: string): Buffer | null {
  if (typeof input !== 'string' || input.length > 256) return null
  const clean = input.replace(/[\s=]+/g, '').toUpperCase()
  if (!clean) return null
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const ch of clean) {
    const idx = B32.indexOf(ch)
    if (idx < 0) return null
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return Buffer.from(out)
}

/** 160 random bits, the size RFC 4226 recommends for an HMAC-SHA-1 secret. */
export function generateSecret(): string {
  return base32Encode(randomBytes(20))
}

function hotp(key: Buffer, counter: number): string {
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(counter))
  const mac = createHmac('sha1', key).update(msg).digest()
  const off = mac[mac.length - 1] & 0x0f
  const bin =
    ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3]
  return String(bin % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0')
}

/** The code for the step containing `nowMs`. */
export function totpAt(secret: string, nowMs: number): string {
  const key = base32Decode(secret)
  if (!key) throw new Error('invalid TOTP secret')
  return hotp(key, Math.floor(nowMs / 1000 / TOTP_PERIOD_S))
}

/** Digits only after trimming spaces; anything else (type, length, non-ASCII digits) is null. */
export function normalizeCode(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 64) return null
  const code = value.replace(/ /g, '')
  return /^[0-9]{6}$/.test(code) ? code : null
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a)
  const y = Buffer.from(b)
  return x.length === y.length && timingSafeEqual(x, y)
}

/**
 * The accepted step number, or null. A step at or below `lastStep` is refused: a code works once,
 * even inside its own window. Every candidate step is compared (no early exit) so timing does not
 * reveal which step matched.
 */
export function verifyTotp(
  secret: string,
  submitted: unknown,
  nowMs: number,
  lastStep: number | null,
): number | null {
  const code = normalizeCode(submitted)
  const key = base32Decode(secret)
  if (!code || !key) return null
  const current = Math.floor(nowMs / 1000 / TOTP_PERIOD_S)
  let accepted: number | null = null
  for (let step = current - TOTP_WINDOW; step <= current + TOTP_WINDOW; step++) {
    if (step < 0) continue
    const match = safeEqual(hotp(key, step), code)
    if (match && (lastStep === null || step > lastStep) && (accepted === null || step > accepted)) {
      accepted = step
    }
  }
  return accepted
}

export function otpauthUri(account: string, secret: string, issuer: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
  return (
    `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}` +
    `&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD_S}`
  )
}

// ---------------------------------------------------------------------------------------------
// Encryption at rest: the secret must be readable to verify a code, so it is encrypted, with a key
// derived from the Auth.js secret and a context label (the session signing key is a different key).
// ---------------------------------------------------------------------------------------------

export function deriveKey(authSecret: string | undefined | null): Buffer | null {
  if (!authSecret) return null
  return Buffer.from(hkdfSync('sha256', authSecret, 'smt-panel-mfa', 'panel-totp-v1', 32))
}

export function encryptSecret(secret: string, key: Buffer): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()])
  return ['v1', iv.toString('base64url'), ct.toString('base64url'), cipher.getAuthTag().toString('base64url')].join('.')
}

/** The plain secret, or null for a wrong key, a tampered value or anything malformed. */
export function decryptSecret(stored: string, key: Buffer): string | null {
  if (typeof stored !== 'string') return null
  const parts = stored.split('.')
  if (parts.length !== 4 || parts[0] !== 'v1') return null
  try {
    const iv = Buffer.from(parts[1], 'base64url')
    const tag = Buffer.from(parts[3], 'base64url')
    if (iv.length !== 12 || tag.length !== 16) return null
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(Buffer.from(parts[2], 'base64url')), decipher.final()]).toString('utf8')
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------------------------
// Recovery codes: 10 x 50 bits, shown once, stored as HMACs.
// ---------------------------------------------------------------------------------------------

// No 0/1/i/l/o: readable when copied from paper.
const RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'

export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT): string[] {
  const codes = new Set<string>()
  while (codes.size < count) {
    let raw = ''
    for (let i = 0; i < 10; i++) raw += RECOVERY_ALPHABET[randomInt(RECOVERY_ALPHABET.length)]
    codes.add(`${raw.slice(0, 5)}-${raw.slice(5)}`)
  }
  return [...codes]
}

/** `abcdefghjk` for any spacing/case of a well formed code, else null (so a TOTP code never matches). */
export function normalizeRecoveryCode(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 64) return null
  const raw = value.replace(/[\s-]/g, '').toLowerCase()
  if (raw.length !== 10) return null
  for (const ch of raw) if (!RECOVERY_ALPHABET.includes(ch)) return null
  return raw
}

export function hashRecoveryCode(code: string, key: Buffer): string {
  const normalized = normalizeRecoveryCode(code)
  if (!normalized) throw new Error('invalid recovery code')
  return createHmac('sha256', key).update(`recovery\0${normalized}`).digest('hex')
}

/** The same environment lookup `src/auth.ts` uses for the session secret, in one place. */
export function authSecretFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return env.AUTH_SECRET || env.NEXTAUTH_SECRET || env.SERVICE_PASSWORD_NEXTAUTHSECRET || undefined
}
