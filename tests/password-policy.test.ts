import { describe, expect, it, vi } from 'vitest'
import { MAX_PASSWORD_BYTES, MIN_PASSWORD_LENGTH, validateNewPassword } from '@/lib/password-policy'
import * as reset from '@/lib/password-reset'

vi.mock('@/lib/db', () => ({ prisma: {} }))
vi.mock('@/lib/auth', () => ({ hashPassword: async (p: string) => p }))


describe('password max length is in BYTES (bcrypt ignores everything past 72)', () => {
  it('accepts exactly 72 bytes and refuses 73 with a clear reason', () => {
    expect(MAX_PASSWORD_BYTES).toBe(72)
    expect(validateNewPassword('a'.repeat(72)).ok).toBe(true)
    const r = validateNewPassword('a'.repeat(73))
    expect(r.ok).toBe(false)
    expect(r.reason).toMatch(/72 bytes/)
  })

  it('counts æ/ø/å as 2 bytes: 37 of them is 74 bytes, 36 is 72', () => {
    expect(validateNewPassword('æ'.repeat(36)).ok).toBe(true)
    expect(validateNewPassword('æ'.repeat(37)).ok).toBe(false)
    expect(validateNewPassword('ø'.repeat(37)).reason).toMatch(/72 bytes/)
  })

  it('counts emoji as 4 bytes', () => {
    expect(validateNewPassword('😀'.repeat(18)).ok).toBe(true)
    expect(validateNewPassword('😀'.repeat(19)).ok).toBe(false)
  })

  it('a huge password is refused, not hashed', () => {
    expect(validateNewPassword('a'.repeat(1_000_000)).ok).toBe(false)
  })

  it('keeps the existing rules (min 8, not blank, strings only)', () => {
    expect(MIN_PASSWORD_LENGTH).toBe(8)
    expect(validateNewPassword('a'.repeat(7)).ok).toBe(false)
    expect(validateNewPassword('        ').ok).toBe(false)
    expect(validateNewPassword({ toString: () => 'abcdefghij' }).ok).toBe(false)
    expect(validateNewPassword(null).ok).toBe(false)
  })

  it('is the same function the reset flow uses', () => {
    expect(reset.validateNewPassword).toBe(validateNewPassword)
    expect(reset.MIN_PASSWORD_LENGTH).toBe(MIN_PASSWORD_LENGTH)
  })
})
