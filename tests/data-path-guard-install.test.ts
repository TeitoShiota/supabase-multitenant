import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

/** The panel service block of the compose file install.sh writes. */
function panelService(file: string): string {
  const text = readFileSync(file, 'utf8')
  const m = text.match(/\n  panel:\n[\s\S]*?(?=\n  \w[\w-]*:\n|\nEOF\n|\n```)/)
  if (!m) throw new Error(`${file}: panel service not found`)
  return m[0]
}

describe.each(['install.sh', 'docs/TESTING.md'])('%s: the panel sees DATA_PATH at the same path as the host', (file) => {
  const panel = panelService(file)

  it('mounts the whole data dir at the identical path', () => {
    expect(panel).toContain('- ${DATA_PATH}:${DATA_PATH}')
  })

  it('does not remap sub-folders to /data/...', () => {
    expect(panel).not.toMatch(/:\/data\/(core|projects)\b/)
  })

  it('passes the host path through as DATA_PATH instead of a container-only /data', () => {
    expect(panel).toContain('DATA_PATH=${DATA_PATH}')
    expect(panel).not.toMatch(/DATA_PATH=\/data\b/)
  })
})

describe('install.sh data dir is absolute (a relative one would not be the same path on the host)', () => {
  it('SUPABASE_MULTITENANT_DATA_DIR is an absolute literal', () => {
    expect(readFileSync('install.sh', 'utf8')).toMatch(/^SUPABASE_MULTITENANT_DATA_DIR="\/[^"]+"$/m)
  })
})

describe('docs name the same-path rule', () => {
  it('README explains it and the opt-out', () => {
    const readme = readFileSync('README.md', 'utf8')
    expect(readme).toMatch(/same (absolute )?path/i)
    expect(readme).toContain('DATA_PATH_GUARD_DISABLED')
  })

  it('README example mounts the data dir at the same path', () => {
    const readme = readFileSync('README.md', 'utf8')
    expect(readme).toContain('-v /etc/supabase-multitenant:/etc/supabase-multitenant')
  })

  it('.env.example documents DATA_PATH_GUARD_DISABLED', () => {
    expect(readFileSync('.env.example', 'utf8')).toContain('DATA_PATH_GUARD_DISABLED')
  })
})
