import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'

import {
  ensureAuthMfaEnv,
  ensureAuthProviderEnv,
  mfaComposeBlockers,
  mfaComposeStructureProblem,
} from '@/lib/auth-providers'

const TOTP = 'GOTRUE_MFA_TOTP_ENROLL_ENABLED'

type Compose = { services: { auth: { environment: Record<string, string> | string[] } } }

describe('compose structure the MFA save depends on', () => {
  it('indents new lines like the file, for an empty environment block in a 4-space file', () => {
    const text = 'services:\n    auth:\n        image: gotrue\n        environment:\n    rest:\n        image: postgrest\n'
    const out = ensureAuthMfaEnv(text)
    const env = (load(out) as Compose).services.auth.environment as Record<string, string>
    expect(env[TOTP]).toContain('${' + TOTP)
  })

  it('the provider save indents a 4-space file correctly as well', () => {
    const text = 'services:\n    auth:\n        image: gotrue\n        environment:\n            GOTRUE_API_HOST: 0.0.0.0\n'
    const env = (load(ensureAuthProviderEnv(text)) as Compose).services.auth.environment as Record<string, string>
    expect(env.GOTRUE_EXTERNAL_GOOGLE_ENABLED).toBeDefined()
  })

  it('accepts comments after services:, auth: and environment: and a quoted service key', () => {
    const text = 'services: # all\n  "auth": # GoTrue\n    environment: # vars\n      A: b\n'
    expect(mfaComposeStructureProblem(text)).toBeNull()
    const env = (load(ensureAuthMfaEnv(text)) as Compose).services.auth.environment as Record<string, string>
    expect(env[TOTP]).toBeDefined()
  })

  it.each([
    ['env_file only', 'services:\n  auth:\n    env_file: a.env\n'],
    ['flow map', 'services:\n  auth:\n    environment: { A: b }\n'],
    ['no auth service', 'services:\n  rest:\n    image: x\n'],
    ['auth only under depends_on', 'services:\n  rest:\n    depends_on:\n      auth:\n        condition: x\n'],
  ])('reports a problem for %s', (_n, text) => {
    expect(mfaComposeStructureProblem(text)).not.toBeNull()
  })

  it.each([
    ['${GOTRUE_MFA_TOTP_ENROLL_ENABLED_OVERRIDE:-5}'],
    ['${OTHER:-${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-true}}'],
    ['prefix-${GOTRUE_MFA_TOTP_ENROLL_ENABLED}'],
  ])('re-points %s instead of treating it as the panel variable', (value) => {
    const text = `services:\n  auth:\n    environment:\n      ${TOTP}: ${value}\n`
    expect(mfaComposeBlockers(text)).toEqual([])
    const env = (load(ensureAuthMfaEnv(text)) as Compose).services.auth.environment as Record<string, string>
    expect(env[TOTP].startsWith('${' + TOTP + ':-')).toBe(true)
  })

  it.each([['${GOTRUE_MFA_TOTP_ENROLL_ENABLED}'], ['${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-false}']])(
    'leaves an outermost panel variable %s alone',
    (value) => {
      const text = `services:\n  auth:\n    environment:\n      ${TOTP}: ${value}\n`
      expect(ensureAuthMfaEnv(text).includes(`${TOTP}: ${value}\n`)).toBe(true)
    }
  )
})
