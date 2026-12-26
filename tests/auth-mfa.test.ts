import { describe, expect, it } from 'vitest'

import {
  MFA_DEFAULTS,
  MFA_MAX_FACTORS_LIMIT,
  ensureAuthMfaEnv,
  mfaEnvEntries,
  mfaKeys,
  mfaView,
  validateMfaInput,
} from '../src/lib/auth-providers'

describe('mfaKeys / mfaView', () => {
  it('uses the names GoTrue reads', () => {
    expect(mfaKeys.totpEnroll).toBe('GOTRUE_MFA_TOTP_ENROLL_ENABLED')
    expect(mfaKeys.totpVerify).toBe('GOTRUE_MFA_TOTP_VERIFY_ENABLED')
    expect(mfaKeys.maxFactors).toBe('GOTRUE_MFA_MAX_ENROLLED_FACTORS')
    expect(mfaKeys.phoneEnroll).toBe('GOTRUE_MFA_PHONE_ENROLL_ENABLED')
    expect(mfaKeys.phoneVerify).toBe('GOTRUE_MFA_PHONE_VERIFY_ENABLED')
  })

  it('reports GoTrue defaults for a project that never saved anything', () => {
    expect(mfaView({})).toEqual({
      totpEnrollEnabled: true,
      totpVerifyEnabled: true,
      maxEnrolledFactors: 10,
      phoneEnabled: false,
    })
    expect(MFA_DEFAULTS.maxEnrolledFactors).toBe(MFA_MAX_FACTORS_LIMIT)
  })

  it('reads what was saved, and falls back to the default for junk', () => {
    expect(
      mfaView({
        GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'false',
        GOTRUE_MFA_TOTP_VERIFY_ENABLED: 'true',
        GOTRUE_MFA_MAX_ENROLLED_FACTORS: '3',
      })
    ).toMatchObject({ totpEnrollEnabled: false, totpVerifyEnabled: true, maxEnrolledFactors: 3 })
    expect(
      mfaView({
        GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'maybe',
        GOTRUE_MFA_MAX_ENROLLED_FACTORS: '3; rm -rf /',
      })
    ).toMatchObject({ totpEnrollEnabled: true, maxEnrolledFactors: 10 })
    // GoTrue runs whatever parses as a number, so the view reports that, not a made-up default.
    expect(mfaView({ GOTRUE_MFA_MAX_ENROLLED_FACTORS: '0' }).maxEnrolledFactors).toBe(0)
    expect(mfaView({ GOTRUE_MFA_MAX_ENROLLED_FACTORS: '20' }).maxEnrolledFactors).toBe(20)
    expect(mfaView({ GOTRUE_MFA_MAX_ENROLLED_FACTORS: '99' }).maxEnrolledFactors).toBe(99)
  })

  it('shows whether phone MFA is on, but never offers to change it', () => {
    expect(mfaView({ GOTRUE_MFA_PHONE_ENROLL_ENABLED: 'true' }).phoneEnabled).toBe(true)
    expect(mfaView({ GOTRUE_MFA_PHONE_VERIFY_ENABLED: 'true' }).phoneEnabled).toBe(true)
  })
})

describe('validateMfaInput', () => {
  const current = { totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 10 }

  it('accepts a partial update and merges it with the current state', () => {
    expect(validateMfaInput({ maxEnrolledFactors: 4 }, current)).toEqual({
      ok: true,
      value: { totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 4 },
    })
  })

  it('turning enrolment off while keeping verification on is allowed (existing factors still log in)', () => {
    expect(validateMfaInput({ totpEnrollEnabled: false }, current)).toMatchObject({ ok: true })
  })

  it('refuses enrolment on with verification off: factors could be made but never confirmed', () => {
    const r = validateMfaInput({ totpVerifyEnabled: false }, current)
    expect(r.ok).toBe(false)
    expect(r.ok === false && r.error).toMatch(/verif/i)
  })

  it('allows both off', () => {
    expect(validateMfaInput({ totpEnrollEnabled: false, totpVerifyEnabled: false }, current)).toMatchObject({
      ok: true,
    })
  })

  it.each([
    ['empty object', {}],
    ['null', null],
    ['array', [true]],
    ['string', 'totpEnrollEnabled'],
    ['number', 1],
  ])('rejects %s', (_n, body) => {
    expect(validateMfaInput(body, current).ok).toBe(false)
  })

  it.each([
    ['string "true"', { totpEnrollEnabled: 'true' }],
    ['number 1', { totpEnrollEnabled: 1 }],
    ['null', { totpVerifyEnabled: null }],
    ['object', { totpVerifyEnabled: {} }],
  ])('rejects a non-boolean toggle: %s', (_n, body) => {
    expect(validateMfaInput(body, current).ok).toBe(false)
  })

  it.each([
    ['zero', 0],
    ['negative', -1],
    ['one over the limit', 11],
    ['huge', 1e9],
    ['float', 2.5],
    ['NaN', NaN],
    ['Infinity', Infinity],
    ['numeric string', '5'],
    ['injection string', '5\nGOTRUE_JWT_SECRET=x'],
    ['null', null],
    ['boolean', true],
  ])('rejects maxEnrolledFactors: %s', (_n, value) => {
    expect(validateMfaInput({ maxEnrolledFactors: value }, current).ok).toBe(false)
  })

  it('accepts the bounds 1 and 10', () => {
    expect(validateMfaInput({ maxEnrolledFactors: 1 }, current)).toMatchObject({ ok: true })
    expect(validateMfaInput({ maxEnrolledFactors: 10 }, current)).toMatchObject({ ok: true })
  })

  it('refuses unknown keys, phone MFA included, instead of ignoring them', () => {
    for (const body of [
      { phoneEnrollEnabled: true },
      { GOTRUE_MFA_PHONE_ENROLL_ENABLED: 'true' },
      { totpEnrollEnabled: true, GOTRUE_JWT_SECRET: 'x' },
      JSON.parse('{"__proto__": {"totpEnrollEnabled": true}, "maxEnrolledFactors": 2}'),
    ]) {
      expect(validateMfaInput(body, current).ok).toBe(false)
    }
  })
})

describe('mfaEnvEntries', () => {
  it('renders all three settings explicitly, as strings, and never touches phone MFA', () => {
    const entries = mfaEnvEntries({ totpEnrollEnabled: false, totpVerifyEnabled: true, maxEnrolledFactors: 4 })
    expect(entries).toEqual({
      GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'false',
      GOTRUE_MFA_TOTP_VERIFY_ENABLED: 'true',
      GOTRUE_MFA_MAX_ENROLLED_FACTORS: '4',
    })
    expect(Object.keys(entries).some((k) => k.includes('PHONE'))).toBe(false)
  })
})

const COMPOSE = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
      # GOTRUE_MFA_TOTP_ENROLL_ENABLED: \${MFA_TOTP_ENROLL_ENABLED}
      # GOTRUE_MFA_MAX_ENROLLED_FACTORS: \${MFA_MAX_ENROLLED_FACTORS}
  rest:
    image: postgrest
    environment:
      PGRST_DB_SCHEMAS: public
`

describe('ensureAuthMfaEnv', () => {
  it('adds the MFA variables to the auth service only, with GoTrue defaults and phone off', () => {
    const out = ensureAuthMfaEnv(COMPOSE)
    const [auth, rest] = out.split('  rest:')
    expect(auth).toContain('      GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-${MFA_TOTP_ENROLL_ENABLED:-true}}')
    expect(auth).toContain('      GOTRUE_MFA_TOTP_VERIFY_ENABLED: ${GOTRUE_MFA_TOTP_VERIFY_ENABLED:-${MFA_TOTP_VERIFY_ENABLED:-true}}')
    expect(auth).toContain('      GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${GOTRUE_MFA_MAX_ENROLLED_FACTORS:-${MFA_MAX_ENROLLED_FACTORS:-10}}')
    expect(auth).toContain('      GOTRUE_MFA_PHONE_ENROLL_ENABLED: ${GOTRUE_MFA_PHONE_ENROLL_ENABLED:-${MFA_PHONE_ENROLL_ENABLED:-false}}')
    expect(auth).toContain('      GOTRUE_MFA_PHONE_VERIFY_ENABLED: ${GOTRUE_MFA_PHONE_VERIFY_ENABLED:-${MFA_PHONE_VERIFY_ENABLED:-false}}')
    expect(rest).not.toContain('GOTRUE_MFA')
  })

  it('is idempotent', () => {
    const once = ensureAuthMfaEnv(COMPOSE)
    expect(ensureAuthMfaEnv(once)).toBe(once)
  })

  it('keeps a hand-set value as the fallback of the panel variable, so it still applies until the panel saves', () => {
    const edited = COMPOSE.replace(
      '      GOTRUE_API_HOST: 0.0.0.0',
      '      GOTRUE_API_HOST: 0.0.0.0\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "false"'
    )
    const out = ensureAuthMfaEnv(edited)
    expect(out.match(/^\s*GOTRUE_MFA_TOTP_ENROLL_ENABLED:/gm)).toHaveLength(1)
    expect(out).toContain('GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-false}')
  })

  it('re-points a line uncommented exactly as the upstream template says, so the panel setting reaches GoTrue', () => {
    const uncommented = COMPOSE.replace(
      '# GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}',
      'GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED}'
    )
    const out = ensureAuthMfaEnv(uncommented)
    expect(out.match(/^\s*GOTRUE_MFA_TOTP_ENROLL_ENABLED:/gm)).toHaveLength(1)
    expect(out).toContain('GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-${MFA_TOTP_ENROLL_ENABLED:-true}}')
    expect(out).not.toContain('${MFA_TOTP_ENROLL_ENABLED}')
  })

  it('leaves a compose without an auth service untouched', () => {
    expect(ensureAuthMfaEnv('services:\n  db:\n    image: pg\n')).toBe('services:\n  db:\n    image: pg\n')
  })

  it('does not break the provider variables ensureAuthProviderEnv adds', async () => {
    const { ensureAuthProviderEnv } = await import('../src/lib/auth-providers')
    const both = ensureAuthMfaEnv(ensureAuthProviderEnv(COMPOSE))
    expect(ensureAuthProviderEnv(both)).toBe(both)
    expect(both).toContain('GOTRUE_EXTERNAL_GITHUB_SECRET')
    expect(both).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS')
  })
})
