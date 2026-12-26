import { describe, expect, it } from 'vitest'

import {
  base32Decode,
  base32Encode,
  decryptSecret,
  deriveKey,
  encryptSecret,
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCode,
  normalizeCode,
  normalizeRecoveryCode,
  otpauthUri,
  totpAt,
  verifyTotp,
} from '@/lib/panel-totp'

// RFC 6238 appendix B, SHA-1, secret "12345678901234567890" (the 6 digit tail of the 8 digit vectors).
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890'))

describe('base32', () => {
  it('round-trips and matches the RFC 4648 vectors', () => {
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI')
    expect(base32Decode('MZXW6YTBOI')?.toString()).toBe('foobar')
    const raw = Buffer.from([0, 255, 1, 254, 128])
    expect(base32Decode(base32Encode(raw))?.equals(raw)).toBe(true)
  })
  it('tolerates case, spaces and padding but rejects other characters', () => {
    expect(base32Decode('mzxw 6ytb oi==')?.toString()).toBe('foobar')
    expect(base32Decode('MZXW6YTB0I')).toBeNull() // 0 is not in the alphabet
    expect(base32Decode('MZXW6YTB-I')).toBeNull()
    expect(base32Decode('')).toBeNull()
  })
})

describe('totp', () => {
  it.each([
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ])('matches the RFC 6238 vector at t=%i', (t, code) => {
    expect(totpAt(RFC_SECRET, t * 1000)).toBe(code)
  })

  it('accepts the current step and one step either side, not two', () => {
    const now = 1111111111 * 1000
    const step = Math.floor(now / 30000)
    const at = (s: number) => totpAt(RFC_SECRET, s * 30000)
    expect(verifyTotp(RFC_SECRET, at(step), now, null)).toBe(step)
    expect(verifyTotp(RFC_SECRET, at(step - 1), now, null)).toBe(step - 1)
    expect(verifyTotp(RFC_SECRET, at(step + 1), now, null)).toBe(step + 1)
    expect(verifyTotp(RFC_SECRET, at(step - 2), now, null)).toBeNull()
    expect(verifyTotp(RFC_SECRET, at(step + 2), now, null)).toBeNull()
  })

  it('refuses a step that is not newer than the last accepted one (replay)', () => {
    const now = 1111111111 * 1000
    const step = Math.floor(now / 30000)
    const code = totpAt(RFC_SECRET, now)
    expect(verifyTotp(RFC_SECRET, code, now, step)).toBeNull()
    expect(verifyTotp(RFC_SECRET, code, now, step + 1)).toBeNull()
    expect(verifyTotp(RFC_SECRET, code, now, step - 1)).toBe(step)
  })

  it('refuses malformed codes without throwing', () => {
    const now = 1111111111 * 1000
    for (const bad of ['', '12345', '1234567', 'abcdef', '050 471x', '０５０４７１', '050471\n050471', 'x'.repeat(10000)]) {
      expect(verifyTotp(RFC_SECRET, bad, now, null)).toBeNull()
    }
    expect(verifyTotp('not base32 !!', '050471', now, null)).toBeNull()
  })

  it('normalizes the way people type codes', () => {
    expect(normalizeCode(' 050 471 ')).toBe('050471')
    expect(normalizeCode(123456 as unknown)).toBeNull()
    expect(normalizeCode(undefined)).toBeNull()
    expect(normalizeCode('1'.repeat(65))).toBeNull()
  })

  it('generates 160 bit secrets that decode back', () => {
    const a = generateSecret()
    const b = generateSecret()
    expect(a).not.toBe(b)
    expect(base32Decode(a)?.length).toBe(20)
  })

  it('builds an otpauth URI with the label and issuer escaped', () => {
    const uri = otpauthUri('a+b@example.com', 'ABCDEFGH', 'Supabase Multitenant')
    expect(uri).toBe(
      'otpauth://totp/Supabase%20Multitenant:a%2Bb%40example.com?secret=ABCDEFGH&issuer=Supabase%20Multitenant&algorithm=SHA1&digits=6&period=30',
    )
    expect(otpauthUri('x&y=z@e.dk', 'AB', 'I')).not.toContain('&y=z')
  })
})

describe('secret encryption', () => {
  const key = deriveKey('a-throwaway-auth-secret-for-tests')!

  it('round-trips and never repeats a ciphertext', () => {
    const a = encryptSecret(RFC_SECRET, key)
    const b = encryptSecret(RFC_SECRET, key)
    expect(a).not.toBe(b)
    expect(a).not.toContain(RFC_SECRET)
    expect(decryptSecret(a, key)).toBe(RFC_SECRET)
  })

  it('fails closed on a wrong key, a tampered value or garbage', () => {
    const enc = encryptSecret(RFC_SECRET, key)
    expect(decryptSecret(enc, deriveKey('another-secret')!)).toBeNull()
    const parts = enc.split('.')
    parts[2] = Buffer.from('tampered').toString('base64url')
    expect(decryptSecret(parts.join('.'), key)).toBeNull()
    for (const junk of ['', 'v1', 'v2.a.b.c', 'v1.a.b', RFC_SECRET, 'v1....']) {
      expect(decryptSecret(junk, key)).toBeNull()
    }
  })

  it('has no key when the auth secret is missing or empty', () => {
    expect(deriveKey(undefined)).toBeNull()
    expect(deriveKey('')).toBeNull()
  })
})

describe('recovery codes', () => {
  const key = deriveKey('a-throwaway-auth-secret-for-tests')!

  it('makes ten distinct codes of 50 bits in a readable shape', () => {
    const codes = generateRecoveryCodes()
    expect(codes).toHaveLength(10)
    expect(new Set(codes).size).toBe(10)
    for (const c of codes) expect(c).toMatch(/^[a-hj-km-np-z2-9]{5}-[a-hj-km-np-z2-9]{5}$/)
  })

  it('hashes the normalized form, so spacing and case do not matter, and the hash hides the code', () => {
    const h = hashRecoveryCode('abcde-fghjk', key)
    expect(hashRecoveryCode(' ABCDE FGHJK ', key)).toBe(h)
    expect(h).not.toContain('abcde')
    expect(hashRecoveryCode('abcde-fghjk', deriveKey('other')!)).not.toBe(h)
  })

  it('recognises only well formed recovery input', () => {
    expect(normalizeRecoveryCode('ABCDE-FGHJK')).toBe('abcdefghjk')
    expect(normalizeRecoveryCode('050471')).toBeNull()
    expect(normalizeRecoveryCode('abcde-fghj')).toBeNull()
    expect(normalizeRecoveryCode('abcde-fghj!')).toBeNull()
    expect(normalizeRecoveryCode(null)).toBeNull()
  })
})

describe('AUTH_SECRET rotation (documented in ADR-0005 and docs/authentication.md)', () => {
  it('recovery codes are keyed from AUTH_SECRET: after a rotation the old hashes match nothing', () => {
    const oldKey = deriveKey('old-throwaway-secret')!
    const newKey = deriveKey('new-throwaway-secret')!
    for (const code of generateRecoveryCodes()) {
      expect(hashRecoveryCode(code, newKey)).not.toBe(hashRecoveryCode(code, oldKey))
    }
  })
})
