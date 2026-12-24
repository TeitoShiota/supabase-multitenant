import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { checkDataPath, dockerVisibleToDaemon, resetDataPathGuardCache, type GuardDeps } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)

describe('dockerVisibleToDaemon: a nonce file in DATA_PATH, looked up through the daemon', () => {
  let dir = ''
  let data = ''
  let sock = ''
  let server: http.Server
  let handler: (req: http.IncomingMessage, res: http.ServerResponse) => void

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-nonce-'))
    data = path.join(dir, 'data')
    fs.mkdirSync(data)
    sock = path.join(dir, 'docker.sock')
    handler = (_req, res) => {
      res.statusCode = 200
      res.end()
    }
    server = http.createServer((req, res) => handler(req, res))
    await new Promise<void>((r) => server.listen(sock, r))
  })
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()))
    fs.rmSync(dir, { recursive: true, force: true })
    resetDataPathGuardCache()
  })

  it('true when the daemon finds the file; asks HEAD /containers/<id>/archive for a file that existed', async () => {
    let seen = { method: '', url: '', existed: false }
    handler = (req, res) => {
      const p = decodeURIComponent(new URL(req.url ?? '', 'http://x').searchParams.get('path') ?? '')
      seen = { method: req.method ?? '', url: req.url ?? '', existed: fs.existsSync(p) }
      res.statusCode = 200
      res.end()
    }
    expect(await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)).toBe(true)
    expect(seen.method).toBe('HEAD')
    expect(seen.url).toMatch(new RegExp(`^/containers/${SELF}/archive\\?path=`))
    expect(seen.existed).toBe(true)
  })

  it('false when the daemon does not find it (another directory behind the same path)', async () => {
    handler = (_req, res) => {
      res.statusCode = 404
      res.end()
    }
    expect(await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)).toBe(false)
  })

  it('removes the file again, on success and on failure', async () => {
    await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)
    handler = (_req, res) => {
      res.statusCode = 500
      res.end()
    }
    await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)
    expect(fs.readdirSync(data)).toEqual([])
  })

  it('uses a different random name each time', async () => {
    const names: string[] = []
    handler = (req, res) => {
      names.push(path.basename(decodeURIComponent(new URL(req.url ?? '', 'http://x').searchParams.get('path') ?? '')))
      res.end()
    }
    await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)
    await dockerVisibleToDaemon({ socketPath: sock })(SELF, data)
    expect(new Set(names).size).toBe(2)
    expect(names[0]).toMatch(/^\.smt-guard-[0-9a-f]{32}$/)
  })

  it('false (no throw) when DATA_PATH is not writable or missing', async () => {
    expect(await dockerVisibleToDaemon({ socketPath: sock })(SELF, path.join(dir, 'missing'))).toBe(false)
  })

  it('false (no throw) when the daemon is down, never answers, or the id is not hex', async () => {
    expect(await dockerVisibleToDaemon({ socketPath: path.join(dir, 'nope.sock') })(SELF, data)).toBe(false)
    handler = () => {}
    expect(await dockerVisibleToDaemon({ socketPath: sock, timeoutMs: 100 })(SELF, data)).toBe(false)
    expect(await dockerVisibleToDaemon({ socketPath: sock })('../../etc', data)).toBe(false)
    expect(await dockerVisibleToDaemon({ socketPath: sock })('', data)).toBe(false)
    expect(fs.readdirSync(data)).toEqual([])
  })

  it('the file name cannot break out of the query string: a data dir with & # ? and unicode', async () => {
    const odd = path.join(data, 'æ&x#y?z a')
    fs.mkdirSync(odd)
    let got = ''
    handler = (req, res) => {
      got = decodeURIComponent(new URL(req.url ?? '', 'http://x').searchParams.get('path') ?? '')
      res.end()
    }
    expect(await dockerVisibleToDaemon({ socketPath: sock })(SELF, odd)).toBe(true)
    expect(path.dirname(got)).toBe(odd)
  })

  it('end to end through checkDataPath: wrong panel (forged /etc files) is not ok when the daemon says 404', async () => {
    const OTHER = 'b'.repeat(64)
    const files = ['hostname', 'hosts', 'resolv.conf']
      .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${OTHER}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
      .join('\n')
    const mountinfo = ['30 20 0:50 / / rw - overlay overlay rw', files, `51 30 8:1 /mnt/b/other ${data} rw - ext4 /dev/sda1 rw`].join('\n')
    handler = (_req, res) => {
      res.statusCode = 404
      res.end()
    }
    const d: GuardDeps = {
      env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
      exists: (p: string) => p === '/.dockerenv',
      readFile: (p: string) => {
        if (p === '/proc/self/mountinfo') return mountinfo + '\n'
        throw new Error('ENOENT')
      },
      hostname: () => 'panel',
      inspect: async () => ({ Id: OTHER, Name: '/other', Mounts: [{ Type: 'bind', Source: data, Destination: data, RW: true }] }),
      listContainers: async () => [{ Id: OTHER, Names: ['/other'], HostConfig: { NetworkMode: 'bridge' } }],
      visibleToDaemon: dockerVisibleToDaemon({ socketPath: sock }),
    }
    expect((await checkDataPath(d)).status).not.toBe('ok')
    // the same panel whose daemon DOES find the file (data dir is a symlink to the same place): ok
    handler = (_req, res) => {
      res.statusCode = 200
      res.end()
    }
    expect((await checkDataPath(d)).status).toBe('ok')
    expect(fs.readdirSync(data)).toEqual([])
  })
})
