import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { DEFAULT_CORE_REF } from '@/lib/core-seed'

describe('install.sh core pin', () => {
  const install = readFileSync('install.sh', 'utf8')

  it('pins the same core ref as the panel default', () => {
    expect(install).toContain(`SUPABASE_CORE_REF="\${SUPABASE_CORE_REF:-${DEFAULT_CORE_REF}}"`)
  })

  it('seeds core/ at that ref and hands the ref to the panel', () => {
    expect(install).toMatch(/fetch --quiet --depth 1 --no-tags "\$\{SUPABASE_CORE_REPO_URL\}" "\$\{SUPABASE_CORE_REF\}"/)
    expect(install).toContain('- SUPABASE_CORE_REF=${SUPABASE_CORE_REF}')
    expect(install).toContain('SUPABASE_CORE_REF=${SUPABASE_CORE_REF}\n')
  })

  it('parses as valid bash', () => {
    execFileSync('bash', ['-n', 'install.sh'])
  })
})
