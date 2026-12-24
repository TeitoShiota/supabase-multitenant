/**
 * The container list the guard uses to rule out a shared network namespace when the daemon gives
 * no writable-layer proof (containerd snapshotter): the HTTP call itself, and hostile answers.
 */
import * as fs from 'fs'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { checkDataPath, dockerList, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SIDECAR = 'b'.repeat(64)
const DATA = '/srv/smt'
const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const etc = ['hostname', 'hosts', 'resolv.conf']
  .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${SIDECAR}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
  .join('\n')
const mountinfo = [rootNoUpper, etc, `51 30 8:17 / ${DATA} rw - ext4 /dev/sdb1 rw`].join('\n')
const answer: InspectedContainer = { Name: '/vpn', Mounts: [{ Type: 'bind', Source: DATA, Destination: DATA, RW: true }] }

function deps(list: () => Promise<unknown>): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => SIDECAR.slice(0, 12),
    inspect: async () => answer,
    listContainers: list,
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('shared network namespace detection', () => {
  const sharer = (mode: string) => async () => [
    { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
    { Id: 'c'.repeat(64), Names: ['/panel'], HostConfig: { NetworkMode: mode } },
  ]

  it('a sharer that names the short id (12 hex) counts', async () => {
    expect((await checkDataPath(deps(sharer(`container:${SIDECAR.slice(0, 12)}`)))).status).toBe('unverified')
  })

  it('a sharer that names the full id counts', async () => {
    expect((await checkDataPath(deps(sharer(`container:${SIDECAR}`)))).status).toBe('unverified')
  })

  it('a container that shares ANOTHER namespace does not block', async () => {
    expect((await checkDataPath(deps(sharer(`container:${'d'.repeat(64)}`)))).status).toBe('ok')
    expect((await checkDataPath(deps(sharer('host')))).status).toBe('ok')
  })

  it('a 3-character target is not a prefix match for the id', async () => {
    expect((await checkDataPath(deps(sharer('container:bbb')))).status).toBe('ok')
  })

  it('an empty target does not match everything', async () => {
    expect((await checkDataPath(deps(sharer('container:')))).status).toBe('ok')
  })

  it.each([[null], [{}], ['x'], [42]])('a malformed list %j is unverified, not ok and not a crash', async (bad) => {
    expect((await checkDataPath(deps(async () => bad))).status).toBe('unverified')
  })

  it('null and junk entries inside the list are skipped', async () => {
    const list = async () => [null, 7, 'x', { HostConfig: null }, { Id: SIDECAR }, { HostConfig: { NetworkMode: 5 } }]
    expect((await checkDataPath(deps(list))).status).toBe('ok')
  })

  it('a sharer found only through a hostile name list still needs a real container: prefix tricks fail', async () => {
    const list = async () => [
      { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
      { Id: 'e'.repeat(64), Names: ['/x'], HostConfig: { NetworkMode: 'container:vpn2' } },
    ]
    expect((await checkDataPath(deps(list))).status).toBe('ok')
  })

  it('a failing list is unverified and the message says why, without a stack', async () => {
    const r = await checkDataPath(
      deps(async () => {
        throw new Error('Docker API timed out after 5000 ms')
      })
    )
    expect(r.status).toBe('unverified')
    expect(r.message).toMatch(/timed out/)
  })
})

describe('dockerList against a real unix-socket docker API', () => {
  let dir: string
  let server: http.Server
  let sock: string
  let handler: http.RequestListener

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-dl-'))
    sock = path.join(dir, 'docker.sock')
    handler = (_req, res) => res.end('[]')
    server = http.createServer((req, res) => handler(req, res))
    await new Promise<void>((r) => server.listen(sock, r))
  })
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()))
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('GETs /containers/json and returns the parsed list', async () => {
    let seen = ''
    handler = (req, res) => {
      seen = `${req.method} ${req.url}`
      res.end(JSON.stringify([{ Id: SIDECAR, HostConfig: { NetworkMode: 'bridge' } }]))
    }
    const out = await dockerList({ socketPath: sock })()
    expect(seen).toBe('GET /containers/json')
    expect(out).toHaveLength(1)
  })

  it('works end to end through checkDataPath', async () => {
    handler = (_req, res) => res.end(JSON.stringify([{ Id: 'c'.repeat(64), HostConfig: { NetworkMode: `container:${SIDECAR}` } }]))
    const d = deps(async () => [])
    d.listContainers = dockerList({ socketPath: sock })
    expect((await checkDataPath(d)).status).toBe('unverified')
  })

  it('rejects a non-200 answer with the status and what was asked', async () => {
    handler = (_req, res) => {
      res.statusCode = 500
      res.end('{}')
    }
    await expect(dockerList({ socketPath: sock })()).rejects.toThrow(/500 for the container list/)
  })

  it('rejects a body that is not JSON', async () => {
    handler = (_req, res) => res.end('<html>')
    await expect(dockerList({ socketPath: sock })()).rejects.toThrow(/JSON/)
  })

  it('rejects an oversized list instead of buffering it', async () => {
    handler = (_req, res) => res.end('x'.repeat(65 * 1024 * 1024))
    await expect(dockerList({ socketPath: sock })()).rejects.toThrow(/too large/)
  })

  it('times out on a daemon that never answers', async () => {
    handler = () => {}
    await expect(dockerList({ socketPath: sock, timeoutMs: 100 })()).rejects.toThrow(/timed out/)
  })

  it('refuses a remote DOCKER_HOST', async () => {
    await expect(dockerList({ dockerHost: 'tcp://10.0.0.1:2375' })()).rejects.toThrow(/unix/)
  })
})
