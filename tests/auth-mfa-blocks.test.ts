import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'

import { ensureAuthMfaEnv, ensureAuthProviderEnv, mfaComposeStructureProblem } from '@/lib/auth-providers'

/** Block scanning: comments, blank lines and nested keys must not move where the auth service ends. */

const compose = (authBody: string, after = '  rest:\n    image: x\n') =>
  `services:\n  auth:\n${authBody}\n${after}`

const envOf = (content: string, service = 'auth'): Record<string, unknown> => {
  const doc = load(content) as { services: Record<string, { environment?: Record<string, unknown> }> }
  return doc.services[service].environment ?? {}
}

describe('auth block scan', () => {
  it('keeps going past comments and blank lines at every indent, and stops at the next service', () => {
    const file = compose(
      [
        '    image: gotrue',
        '    environment:',
        '      A: "1"',
        '# column 0',
        '',
        '  # service indent',
        '      GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-true}',
      ].join('\n')
    )
    const once = ensureAuthMfaEnv(file)
    const env = envOf(once)
    expect(Object.keys(env).filter((k) => k === 'GOTRUE_MFA_TOTP_ENROLL_ENABLED')).toHaveLength(1)
    expect(env.GOTRUE_MFA_TOTP_VERIFY_ENABLED).toBeDefined()
    expect(envOf(once, 'rest')).toEqual({})
    expect(ensureAuthMfaEnv(once)).toBe(once)
  })

  it('a trailing comment at the end of the file stays valid and the provider save is idempotent', () => {
    const file = compose('    environment:\n      A: "1"', '  # nothing follows\n')
    const once = ensureAuthProviderEnv(file)
    expect(() => load(once)).not.toThrow()
    expect(ensureAuthProviderEnv(once)).toBe(once)
  })

  it('an environment: inside an x-* field is not the service environment', () => {
    const file = compose('    x-notes:\n      environment:\n        N: "1"\n    image: gotrue')
    expect(mfaComposeStructureProblem(file)).toMatch(/environment/)
    expect(ensureAuthMfaEnv(file)).toBe(file)
  })
})
