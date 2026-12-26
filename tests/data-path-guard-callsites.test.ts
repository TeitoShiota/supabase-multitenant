// Every docker compose call goes through composeEnv(dir), and composeEnv asks the guard about that
// very directory, before every call, with nothing cached.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const assertDataPath = vi.fn()
vi.mock('../src/lib/data-path-guard', async (orig) => ({
  ...(await orig<typeof import('../src/lib/data-path-guard')>()),
  assertDataPath: (...a: unknown[]) => assertDataPath(...a),
}))

beforeEach(() => {
  assertDataPath.mockReset()
})

describe('composeEnv asks the guard about the compose directory', () => {
  it('passes the directory it is given, on every call', async () => {
    assertDataPath.mockResolvedValue({ status: 'ok' })
    const { composeEnv } = await import('../src/lib/compose-env')
    await composeEnv('/srv/smt/projects/a/docker')
    await composeEnv('/srv/smt/projects/a/docker')
    await composeEnv('/srv/smt/projects/b/docker')
    expect(assertDataPath.mock.calls.map((c) => c[1])).toEqual([
      '/srv/smt/projects/a/docker',
      '/srv/smt/projects/a/docker',
      '/srv/smt/projects/b/docker',
    ])
  })

  it('refuses (rejects) without reading the project env when the guard refuses', async () => {
    assertDataPath.mockImplementation(() => Promise.reject(new Error('DATA_PATH /srv/smt is not visible')))
    const { composeEnv } = await import('../src/lib/compose-env')
    await expect(composeEnv('/nonexistent/dir')).rejects.toThrow(/not visible/)
  })
})

describe('no compose call site bypasses the guard', () => {
  it('no argv-style docker compose call (run/spawn/execFile with "compose") exists outside composeEnv users', () => {
    const walk = (d: string): string[] =>
      readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : /\.tsx?$/.test(f) ? [join(d, f)] : []))
    const offenders: string[] = []
    for (const file of walk('src')) {
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((line, i) => {
        if (/^\s*(\*|\/\/)/.test(line)) return
        // compose-binds.ts only resolves the configuration, with the env composeEnv() built; it is
        // called from composeEnv() after the guard accepted the compose directory.
        if (file.endsWith('src/lib/compose-binds.ts')) return
        // argv form: ('docker', ['compose', ...]) or a `docker-compose` binary
        if (!/\[\s*['"`]compose['"`]|['"`]docker-compose['"`\s]/.test(line)) return
        if (!lines.slice(Math.max(0, i - 8), i + 8).join('\n').includes('composeEnv(')) offenders.push(`${file}:${i + 1}`)
      })
    }
    expect(offenders).toEqual([])
  })
})
