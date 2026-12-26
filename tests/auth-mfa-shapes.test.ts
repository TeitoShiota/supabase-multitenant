import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'

import { ensureAuthMfaEnv, mfaComposeBlockers } from '@/lib/auth-providers'

/**
 * How an operator may have written a managed GOTRUE_MFA_* line in the auth service. A line is either
 * re-pointed at the panel's variable (the old value kept as the innermost fallback) or reported as a
 * blocker so the save is refused: never left alone while the panel reports success.
 */

type Compose = { services: Record<string, { environment?: Record<string, string> | string[] }> }

const compose = (authEnv: string) => `services:
  auth:
    image: supabase/gotrue
    environment:
${authEnv}
  rest:
    image: postgrest
`

const MAX = 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'

function authEnv(text: string) {
  return (load(text) as Compose).services.auth.environment
}

describe('managed MFA line shapes in the auth service', () => {
  it.each([
    ['hard-coded number', `      ${MAX}: 5`, `\${${MAX}:-5}`],
    ['hard-coded quoted', `      ${MAX}: "5"`, `\${${MAX}:-5}`],
    ['stock variable', `      ${MAX}: \${MFA_MAX_ENROLLED_FACTORS}`, `\${${MAX}:-\${MFA_MAX_ENROLLED_FACTORS:-10}}`],
    ['quoted stock variable', `      ${MAX}: "\${MFA_MAX_ENROLLED_FACTORS}"`, `\${${MAX}:-\${MFA_MAX_ENROLLED_FACTORS:-10}}`],
    ['defaulted stock variable', `      ${MAX}: \${MFA_MAX_ENROLLED_FACTORS:-7}`, `\${${MAX}:-\${MFA_MAX_ENROLLED_FACTORS:-7}}`],
    ['empty value', `      ${MAX}:`, `\${${MAX}:-10}`],
  ])('re-points a %s line', (_name, line, expected) => {
    const out = ensureAuthMfaEnv(compose(line))
    expect((authEnv(out) as Record<string, string>)[MAX]).toBe(expected)
    expect(mfaComposeBlockers(compose(line))).toEqual([])
    expect(ensureAuthMfaEnv(out)).toBe(out) // idempotent
  })

  it('re-points a list-form line and adds missing keys as list items, keeping the YAML valid', () => {
    const list = compose(`      - GOTRUE_API_HOST=0.0.0.0\n      - ${MAX}=5`)
    const out = ensureAuthMfaEnv(list)
    const env = authEnv(out) as string[]
    expect(Array.isArray(env)).toBe(true)
    expect(env).toContain(`${MAX}=\${${MAX}:-5}`)
    expect(env.some((e) => e.startsWith('GOTRUE_MFA_TOTP_ENROLL_ENABLED='))).toBe(true)
    expect(env).toContain('GOTRUE_API_HOST=0.0.0.0')
    expect(ensureAuthMfaEnv(out)).toBe(out)
  })

  it.each([
    ['a trailing comment', `      ${MAX}: 5 # keep low`],
    ['a block scalar', `      ${MAX}: |\n        5`],
    ['a flow sequence', `      ${MAX}: [5]`],
    ['a quoted list item', `      - "${MAX}=5"`],
    ['a value with a space', `      ${MAX}: "5 6"`],
  ])('reports %s as a blocker and leaves the file alone', (_name, line) => {
    const text = compose(line)
    expect(mfaComposeBlockers(text)).toEqual([MAX])
  })

  it('does not see a managed key that only appears in another service', () => {
    const text = `${compose('      GOTRUE_API_HOST: 0.0.0.0')}    environment:\n      ${MAX}: 5\n`
    expect(mfaComposeBlockers(text)).toEqual([])
  })

  it('does not mistake a longer key for a managed one', () => {
    const text = compose(`      ${MAX}_EXTRA: 5`)
    const env = authEnv(ensureAuthMfaEnv(text)) as Record<string, string>
    expect(String(env[`${MAX}_EXTRA`])).toBe('5')
    expect(env[MAX]).toBe(`\${${MAX}:-\${MFA_MAX_ENROLLED_FACTORS:-10}}`)
  })
})
