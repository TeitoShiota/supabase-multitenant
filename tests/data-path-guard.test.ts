import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  DataPathError,
  assertDataPath,
  checkDataPath,
  dockerInspect,
  findSelfContainerId,
  resetDataPathGuardCache,
  verifyDataPathAtStartup,
  type GuardDeps,
  type InspectedContainer,
} from '../src/lib/data-path-guard'

import { mountinfoFor } from './helpers/mountinfo'

const ID = 'a'.repeat(64)

/** Deps for a panel running in a container whose docker API answers `container`. */
function inContainer(
  container: InspectedContainer | Error,
  env: Record<string, string | undefined> = {}
): GuardDeps & { inspected: string[] } {
  const inspected: string[] = []
  return {
    inspected,
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: '/srv/smt', ...env },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return mountinfoFor(ID, container)
      throw new Error(`ENOENT ${p}`)
    },
    hostname: () => ID.slice(0, 12),
    listContainers: async () => [{ Id: ID, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }],
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
    inspect: async (id) => {
      inspected.push(id)
      if (container instanceof Error) throw container
      return container
    },
  }
}

const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

describe('checkDataPath: verdicts', () => {
  it('ok when DATA_PATH is bind-mounted at the same path on the host', async () => {
    const deps = inContainer({ Mounts: [bind('/srv/smt', '/srv/smt'), bind('/var/run/docker.sock', '/var/run/docker.sock')] })
    const r = await checkDataPath(deps)
    expect(r).toMatchObject({ status: 'ok', reason: 'bind-mount', dataPath: '/srv/smt' })
    expect(deps.inspected).toEqual([ID])
  })

  it('ok when an ancestor is mounted at the same path (DATA_PATH is a subdirectory)', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv', '/srv')] }))
    expect(r.status).toBe('ok')
  })

  it('mismatch when the host source differs from the container path, naming both paths', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/etc/supabase-multitenant', '/srv/smt')] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv/smt')
    expect(r.message).toContain('/etc/supabase-multitenant')
  })

  it('mismatch when only sub-folders are mounted (the old install.sh layout)', async () => {
    const r = await checkDataPath(
      inContainer(
        { Mounts: [bind('/etc/supabase-multitenant/core', '/data/core'), bind('/etc/supabase-multitenant/projects', '/data/projects')] },
        { DATA_PATH: '/data' }
      )
    )
    expect(r.status).toBe('mismatch')
    expect(r.message).toMatch(/not (a )?(bind )?mount/i)
    expect(r.message).toContain('/data')
  })

  it('mismatch when DATA_PATH is not mounted at all', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/var/run/docker.sock', '/var/run/docker.sock')] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv/smt')
  })

  it('mismatch for a named volume: the host daemon cannot see a path inside it', async () => {
    const r = await checkDataPath(
      inContainer({ Mounts: [{ Type: 'volume', Name: 'smt', Source: '/var/lib/docker/volumes/smt/_data', Destination: '/srv/smt', RW: true }] })
    )
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/var/lib/docker/volumes/smt/_data')
  })

  it('mismatch for a tmpfs mount', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [{ Type: 'tmpfs', Destination: '/srv/smt' }] }))
    expect(r.status).toBe('mismatch')
  })

  it('mismatch when an ancestor mount maps to a different host path', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/mnt/disk', '/srv')] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/mnt/disk/smt')
  })

  it('mismatch when a nested mount under DATA_PATH points somewhere else', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv/smt', '/srv/smt'), bind('/mnt/big', '/srv/smt/projects')] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv/smt/projects')
    expect(r.message).toContain('/mnt/big')
  })

  it('the longest covering mount decides', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/other', '/srv'), bind('/srv/smt', '/srv/smt')] }))
    expect(r.status).toBe('ok')
  })

  it('a mount whose destination only shares a string prefix does not cover DATA_PATH', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv/smt2', '/srv/smt2')] }))
    expect(r.status).toBe('mismatch')
  })

  it('normalises trailing slashes and dot segments before comparing', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv/smt/', '/srv/smt')] }, { DATA_PATH: '/srv/./smt/' }))
    expect(r.status).toBe('ok')
  })

  it('does not accept .. that walks out of the mount', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv/smt', '/srv/smt')] }, { DATA_PATH: '/srv/smt/../other' }))
    expect(r.status).toBe('mismatch')
  })

  it('mismatch for a relative DATA_PATH: compose would resolve it against the host cwd', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/srv/smt', '/srv/smt')] }, { DATA_PATH: 'data' }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('absolute')
  })

  it('handles unicode and spaces in the path', async () => {
    const p = '/srv/smt data/æøå'
    const r = await checkDataPath(inContainer({ Mounts: [bind(p, p)] }, { DATA_PATH: p }))
    expect(r.status).toBe('ok')
  })

  it('uses the default data directory when DATA_PATH is unset in production', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [bind('/etc/supabase-multitenant', '/etc/supabase-multitenant')] }, { DATA_PATH: undefined }))
    expect(r).toMatchObject({ status: 'ok', dataPath: '/etc/supabase-multitenant' })
  })
})

describe('checkDataPath: not in a container, development, opt-out', () => {
  it('is ok when the panel does not run in a container (paths are host paths already)', async () => {
    const deps = inContainer(new Error('must not be called'))
    deps.exists = () => false
    deps.readFile = () => ''
    const r = await checkDataPath(deps)
    expect(r).toMatchObject({ status: 'ok', reason: 'not-in-container' })
    expect(deps.inspected).toEqual([])
  })

  it('does nothing outside production mode', async () => {
    const deps = inContainer(new Error('must not be called'), { SUPABASE_MULTITENANT_MODE: undefined })
    const r = await checkDataPath(deps)
    expect(r).toMatchObject({ status: 'ok', reason: 'development' })
    expect(deps.inspected).toEqual([])
  })

  it('can be switched off explicitly', async () => {
    const deps = inContainer(new Error('must not be called'), { DATA_PATH_GUARD_DISABLED: '1' })
    const r = await checkDataPath(deps)
    expect(r).toMatchObject({ status: 'ok', reason: 'disabled' })
  })

  it('"0" or empty does not switch it off', async () => {
    for (const v of ['0', '', 'false']) {
      const r = await checkDataPath(inContainer({ Mounts: [] }, { DATA_PATH_GUARD_DISABLED: v }))
      expect(r.status, v).toBe('mismatch')
    }
  })
})

describe('checkDataPath: cannot verify', () => {
  it('unverified when the docker API is unreachable', async () => {
    const r = await checkDataPath(inContainer(new Error('connect ENOENT /var/run/docker.sock')))
    expect(r.status).toBe('unverified')
    expect(r.message).toContain('ENOENT')
  })

  it('unverified when the answer has no Mounts array', async () => {
    const r = await checkDataPath(inContainer({} as InspectedContainer))
    expect(r.status).toBe('unverified')
  })

  it('unverified when a mount entry is garbage', async () => {
    const r = await checkDataPath(inContainer({ Mounts: [null, 'x', 7] } as unknown as InspectedContainer))
    expect(r.status).toBe('unverified')
  })

  it('unverified when the own container id cannot be found', async () => {
    const deps = inContainer({ Mounts: [] })
    deps.readFile = () => '1 2 0:3 / / rw - overlay overlay rw\n'
    deps.hostname = () => 'custom-hostname'
    const r = await checkDataPath(deps)
    expect(r.status).toBe('unverified')
    expect(deps.inspected).toEqual([])
  })
})

describe('findSelfContainerId', () => {
  it('reads the id from the container bind mounts in mountinfo', () => {
    const mi = `4 2 8:1 /var/lib/docker/containers/${'b'.repeat(64)}/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw\n`
    expect(findSelfContainerId(mi, 'whatever')).toBe('b'.repeat(64))
  })

  it('falls back to a default (12 hex) hostname', () => {
    expect(findSelfContainerId('', 'abcdef012345')).toBe('abcdef012345')
  })

  it('refuses a hostname that is not a container id', () => {
    for (const h of ['panel', '../../etc', 'ABCDEF012345', 'abc/def', 'g'.repeat(12), '']) {
      expect(findSelfContainerId('', h), h).toBeNull()
    }
  })

  it('never lets mountinfo text build a path', () => {
    expect(findSelfContainerId('x /containers/../../etc/hostname y', 'x')).toBeNull()
  })
})

describe('assertDataPath / verifyDataPathAtStartup', () => {
  beforeEach(() => resetDataPathGuardCache())

  it('throws DataPathError with the message on mismatch', async () => {
    const deps = inContainer({ Mounts: [bind('/etc/x', '/srv/smt')] })
    await expect(assertDataPath(deps)).rejects.toBeInstanceOf(DataPathError)
    await expect(assertDataPath(deps)).rejects.toThrow(/(?=[\s\S]*\/srv\/smt)(?=[\s\S]*\/etc\/x)/)
  })

  it('throws when it cannot verify (fails closed before a compose call)', async () => {
    await expect(assertDataPath(inContainer(new Error('docker down')))).rejects.toThrow(/docker down/)
  })

  it('resolves when ok', async () => {
    await expect(assertDataPath(inContainer({ Mounts: [bind('/srv/smt', '/srv/smt')] }))).resolves.toMatchObject({ status: 'ok' })
  })

  it('startup: throws on mismatch (refuses to run)', async () => {
    await expect(verifyDataPathAtStartup(inContainer({ Mounts: [] }))).rejects.toBeInstanceOf(DataPathError)
  })

  it('startup: only warns when docker cannot be asked yet, so a daemon restart does not crash-loop the panel', async () => {
    const warnings: string[] = []
    await expect(verifyDataPathAtStartup(inContainer(new Error('docker down')), (m) => warnings.push(m))).resolves.toBeUndefined()
    expect(warnings.join('\n')).toContain('docker down')
  })
})

describe('dockerInspect against a real unix-socket docker API', () => {
  let dir: string
  let server: http.Server
  let sock: string
  let handler: http.RequestListener

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-dp-'))
    sock = path.join(dir, 'docker.sock')
    handler = (_req, res) => res.end('{}')
    server = http.createServer((req, res) => handler(req, res))
    await new Promise<void>((r) => server.listen(sock, r))
  })
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()))
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('GETs /containers/<id>/json and returns the parsed body', async () => {
    let seen = ''
    handler = (req, res) => {
      seen = `${req.method} ${req.url}`
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ Mounts: [bind('/srv/smt', '/srv/smt')] }))
    }
    const out = await dockerInspect({ socketPath: sock })(ID)
    expect(seen).toBe(`GET /containers/${ID}/json`)
    expect(out.Mounts).toHaveLength(1)
  })

  it('works end to end through checkDataPath', async () => {
    const answer = { Mounts: [bind('/etc/x', '/srv/smt')] }
    handler = (_req, res) => res.end(JSON.stringify(answer))
    const deps = inContainer(answer)
    deps.inspect = dockerInspect({ socketPath: sock })
    expect((await checkDataPath(deps)).status).toBe('mismatch')
  })

  it('rejects an id that is not hex, before any request', async () => {
    let hit = false
    handler = (_req, res) => {
      hit = true
      res.end('{}')
    }
    await expect(dockerInspect({ socketPath: sock })('../../images/json')).rejects.toThrow(/container id/)
    expect(hit).toBe(false)
  })

  it('rejects a non-200 answer with the status', async () => {
    handler = (_req, res) => {
      res.statusCode = 404
      res.end('{"message":"No such container"}')
    }
    await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/404/)
  })

  it('rejects a body that is not JSON', async () => {
    handler = (_req, res) => res.end('<html>')
    await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/JSON/)
  })

  it('rejects an oversized body instead of buffering it', async () => {
    handler = (_req, res) => res.end('x'.repeat(5 * 1024 * 1024))
    await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/too large/)
  })

  it('times out on a daemon that never answers', async () => {
    handler = () => {}
    await expect(dockerInspect({ socketPath: sock, timeoutMs: 100 })(ID)).rejects.toThrow(/timed out/)
  })

  it('reports a missing socket', async () => {
    await expect(dockerInspect({ socketPath: path.join(dir, 'nope.sock') })(ID)).rejects.toThrow(/ENOENT/)
  })

  it('refuses a remote DOCKER_HOST it cannot inspect over a unix socket', async () => {
    await expect(dockerInspect({ dockerHost: 'tcp://10.0.0.1:2375' })(ID)).rejects.toThrow(/unix/)
  })

  it('takes the socket from a unix:// DOCKER_HOST', async () => {
    handler = (_req, res) => res.end(JSON.stringify({ Mounts: [] }))
    const out = await dockerInspect({ dockerHost: `unix://${sock}` })(ID)
    expect(out.Mounts).toEqual([])
  })
})
