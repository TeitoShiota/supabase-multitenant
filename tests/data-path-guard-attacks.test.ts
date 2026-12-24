// Reviewer attack cases for the DATA_PATH guard: hostile or odd values that must still fail closed
// (or pass for the right reason), secrets that must not reach an error, and compose call sites
// that must not slip past the guard.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'

import {
  assertDataPath,
  checkDataPath,
  dockerInspect,
  resetDataPathGuardCache,
  type GuardDeps,
  type InspectedContainer,
} from '../src/lib/data-path-guard'

import { mountinfoFor } from './helpers/mountinfo'

const ID = 'b'.repeat(64)
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

function deps(container: InspectedContainer, env: Record<string, string | undefined> = {}): GuardDeps & { calls: number } {
  const d = {
    calls: 0,
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: '/srv/smt', ...env },
    exists: (p: string) => p === '/.dockerenv',
    readFile: () => mountinfoFor(ID, container),
    hostname: () => 'panel',
    listContainers: async () => [{ Id: ID, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }],
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
    inspect: async () => {
      d.calls++
      return container
    },
  }
  return d
}

afterEach(() => resetDataPathGuardCache())

describe('DATA_PATH guard: hostile values fail closed', () => {
  it('DATA_PATH=/ is never covered by a bind mount', async () => {
    const r = await checkDataPath(deps({ Mounts: [bind('/srv', '/srv'), bind('/', '/host')] }, { DATA_PATH: '/' }))
    expect(r.status).toBe('mismatch')
  })

  it('a destination with .. that normalises elsewhere does not cover DATA_PATH', async () => {
    const r = await checkDataPath(deps({ Mounts: [bind('/srv/smt', '/srv/smt/../other')] }))
    expect(r.status).toBe('mismatch')
  })

  it('whitespace or a newline around DATA_PATH is not silently trimmed into a pass', async () => {
    for (const DATA_PATH of ['/srv/smt ', '/srv/smt\n', ' /srv/smt']) {
      const r = await checkDataPath(deps({ Mounts: [bind('/srv/smt', '/srv/smt')] }, { DATA_PATH }))
      expect(r.status, JSON.stringify(DATA_PATH)).not.toBe('ok')
    }
  })

  it('a host source with a trailing slash still counts as the same path', async () => {
    const r = await checkDataPath(deps({ Mounts: [bind('/srv/smt/', '/srv/smt')] }))
    expect(r.status).toBe('ok')
  })

  it('a bind whose Source is not a string (wrong type from a hostile API) is a mismatch, not a crash', async () => {
    const r = await checkDataPath(deps({ Mounts: [{ Type: 'bind', Source: 42 as unknown as string, Destination: '/srv/smt' }] }))
    expect(r.status).toBe('mismatch')
  })

  it('a ok verdict is cached, a failure is not (the next compose call asks again)', async () => {
    const bad = deps({ Mounts: [] })
    await expect(assertDataPath(bad)).rejects.toThrow(/DATA_PATH/)
    await expect(assertDataPath(bad)).rejects.toThrow(/DATA_PATH/)
    expect(bad.calls).toBe(2)
    const good = deps({ Mounts: [bind('/srv/smt', '/srv/smt')] })
    await Promise.all([assertDataPath(good), assertDataPath(good), assertDataPath(good)])
    await assertDataPath(good)
    expect(good.calls).toBeLessThanOrEqual(3)
  })
})

describe('DATA_PATH guard: no secret reaches an error', () => {
  it('a DOCKER_HOST with credentials is refused without echoing the password', async () => {
    const err = await dockerInspect({ dockerHost: 'tcp://admin:hunter2-secret@docker.example:2376' })(ID).catch((e: Error) => e)
    expect(err).toBeInstanceOf(Error)
    expect(String((err as Error).message)).not.toMatch(/hunter2|admin:/)
  })
})

describe('DATA_PATH guard: no compose call site bypasses it', () => {
  it('no argv-style docker compose call (run/spawn/execFile with "compose") exists outside composeEnv users', () => {
    const walk = (d: string): string[] =>
      readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : /\.tsx?$/.test(f) ? [join(d, f)] : []))
    const offenders: string[] = []
    for (const file of walk('src')) {
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((line, i) => {
        if (/^\s*(\*|\/\/)/.test(line)) return
        // argv form: ('docker', ['compose', ...]) or a `docker-compose` binary
        if (!/\[\s*['"`]compose['"`]|['"`]docker-compose['"`\s]/.test(line)) return
        if (!lines.slice(Math.max(0, i - 8), i + 8).join('\n').includes('composeEnv(')) offenders.push(`${file}:${i + 1}`)
      })
    }
    expect(offenders).toEqual([])
  })
})
