import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'

import {
  ensureAuthMfaEnv,
  ensureAuthProviderEnv,
  mfaComposeBlockers,
} from '@/lib/auth-providers'

/**
 * Class sweep for "the scan covers the whole auth service": every field of the service that is not
 * `environment:` (x-* before and after, labels, build args, a sibling service) must not count as
 * environment, be rewritten, or hide a missing key. And a managed value spread over several lines
 * is refused, not wrapped on its first line.
 */

type Doc = { services: Record<string, { environment?: Record<string, unknown> | string[] }> }
const envOf = (content: string, service = 'auth') => {
  const e = (load(content) as Doc).services[service].environment ?? {}
  return Array.isArray(e) ? Object.fromEntries(e.map((x) => [x.slice(0, x.indexOf("=")), x.slice(x.indexOf("=") + 1)])) : e
}

const OTHER = ['labels:', '  - GOTRUE_MFA_MAX_ENROLLED_FACTORS=5', '  - GOTRUE_EXTERNAL_GITHUB_ENABLED=true']
const place = {
  'x-field before environment': (env: string) =>
    ['x-defaults:', '  GOTRUE_MFA_TOTP_ENROLL_ENABLED: "${MFA_TOTP_ENROLL_ENABLED}"', '  GOTRUE_EXTERNAL_GITHUB_ENABLED: "1"', env].join('\n'),
  'x-field after environment': (env: string) =>
    [env, 'x-ops:', '  GOTRUE_MFA_TOTP_ENROLL_ENABLED: "${MFA_TOTP_ENROLL_ENABLED}"', '  GOTRUE_EXTERNAL_GITHUB_ENABLED: "1"'].join('\n'),
  'labels before environment': (env: string) => [...OTHER, env].join('\n'),
  'labels after environment': (env: string) => [env, ...OTHER].join('\n'),
  'build args': (env: string) => ['build:', '  args:', '    GOTRUE_MFA_MAX_ENROLLED_FACTORS: "5"', env].join('\n'),
} as Record<string, (env: string) => string>

const indent = (s: string) => s.split('\n').map((l) => (l ? `    ${l}` : l)).join('\n')
const file = (body: string) => `services:\n  auth:\n    image: gotrue\n${indent(body)}\n  rest:\n    image: x\n`

describe('only the environment: block of auth is scanned', () => {
  for (const [name, wrap] of Object.entries(place)) {
    it(`MFA: ${name}`, () => {
      const src = file(wrap('environment:\n  A: "1"'))
      const once = ensureAuthMfaEnv(src)
      expect(() => load(once)).not.toThrow()
      const env = envOf(once)
      for (const key of ['GOTRUE_MFA_TOTP_ENROLL_ENABLED', 'GOTRUE_MFA_TOTP_VERIFY_ENABLED', 'GOTRUE_MFA_MAX_ENROLLED_FACTORS']) {
        expect(String(env[key])).toContain(`\${${key}`)
      }
      // the foreign lines are byte-identical
      for (const l of src.split('\n').filter((x) => /MFA|EXTERNAL/.test(x))) expect(once).toContain(l)
      expect(ensureAuthMfaEnv(once)).toBe(once)
      expect(mfaComposeBlockers(src)).toEqual([])
    })
    it(`provider: ${name}`, () => {
      const src = file(wrap('environment:\n  A: "1"'))
      const once = ensureAuthProviderEnv(src)
      expect(() => load(once)).not.toThrow()
      expect(Object.keys(envOf(once)).some((k) => k.startsWith('GOTRUE_EXTERNAL_GITHUB_ENABLED'))).toBe(true)
      expect(ensureAuthProviderEnv(once)).toBe(once)
    })
  }

  it('an environment block that ends at a sibling key is not extended past it', () => {
    const src = file('environment:\n  A: "1"\n# note\nlabels:\n  - x=1')
    const once = ensureAuthMfaEnv(src)
    expect(envOf(once).GOTRUE_MFA_MAX_ENROLLED_FACTORS).toBeDefined()
    expect(once).toContain('labels:\n      - x=1')
  })

  it('an empty environment: block followed by a sibling key still gets valid YAML', () => {
    const once = ensureAuthMfaEnv(file('environment:\nlabels:\n  - x=1'))
    expect(envOf(once).GOTRUE_MFA_TOTP_ENROLL_ENABLED).toBeDefined()
  })
})

describe('a managed value over several lines is refused, never wrapped', () => {
  const key = 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'
  const shapes: Record<string, string> = {
    'value on next line': `environment:\n  ${key}:\n    5`,
    'comment then value on next line': `environment:\n  ${key}: # cap\n    5`,
    'blank line then value': `environment:\n  ${key}:\n\n    5`,
    'folded plain scalar': `environment:\n  ${key}: 5\n    6`,
    'list item folded': `environment:\n  - ${key}=5\n    6`,
  }
  for (const [name, body] of Object.entries(shapes)) {
    it(name, () => {
      const src = file(body)
      expect(mfaComposeBlockers(src)).toContain(key)
      expect(ensureAuthMfaEnv(src)).toContain(`${key}`)
    })
  }
  it('a following sibling key at the same indent is not a continuation', () => {
    expect(mfaComposeBlockers(file(`environment:\n  ${key}: 5\n  B: "1"`))).toEqual([])
  })
})
