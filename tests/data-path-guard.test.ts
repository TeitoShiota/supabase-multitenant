import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  DataPathError,
  assertDataPath,
  checkDataPath,
  dockerHostSees,
  dockerInspect,
  verifyDataPathAtStartup,
  type GuardDeps,
  type HostSees,
  type InspectedContainer,
} from '../src/lib/data-path-guard'

const ID = 'a'.repeat(64)
const DATA = '/srv/smt'
const MOUNTINFO =
  `1 2 0:3 / / rw - overlay overlay rw\n` +
  `4 2 8:1 /var/lib/docker/containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n` +
  `9 2 8:1 /etc/other ${DATA} rw - ext4 /dev/sda1 rw\n`

/** Deps for a panel running in a container; `answers` maps a directory to what the host daemon sees. */
function inContainer(
  answers: HostSees | Record<string, HostSees>,
  env: Record<string, string | undefined> = {},
  inspected: InspectedContainer | Error = { Mounts: [{ Type: 'bind', Source: DATA, Destination: DATA }] }
): GuardDeps & { asked: string[] } {
  const asked: string[] = []
  return {
    asked,
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA, ...env },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return MOUNTINFO
      throw new Error(`ENOENT ${p}`)
    },
    hostname: () => ID.slice(0, 12),
    inspect: async () => {
      if (inspected instanceof Error) throw inspected
      return inspected
    },
    hostSees: async (dir) => {
      asked.push(dir)
      return typeof answers === 'string' ? answers : (answers[dir] ?? 'unknown')
    },
  }
}

describe('checkDataPath: verdicts follow what the host daemon sees', () => {
  it('ok when the host finds the files at the same path (data root and projects base)', async () => {
    const d = inContainer('yes')
    const r = await checkDataPath(d)
    expect(r).toMatchObject({ status: 'ok', reason: 'host-sees' })
    expect(d.asked).toEqual([DATA, `${DATA}/projects`])
  })

  it('mismatch when the host does not find them, naming the path and both views', async () => {
    const r = await checkDataPath(inContainer('no', {}, { Mounts: [{ Type: 'bind', Source: '/etc/supabase-multitenant', Destination: DATA }] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(DATA)
    // hints: this process's own mountinfo, and the daemon's list for this container
    expect(r.message).toContain('/etc/other')
    expect(r.message).toContain('/etc/supabase-multitenant')
    expect(r.message).toContain(`-v ${DATA}:${DATA}`)
  })

  it('the old install.sh layout (sub-folders at /data/...) is a mismatch', async () => {
    const r = await checkDataPath(inContainer('no', { DATA_PATH: '/data' }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/data')
  })

  it('a hint that cannot be had (daemon down) never changes the verdict', async () => {
    const r = await checkDataPath(inContainer('no', {}, new Error('docker down')))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(DATA)
  })

  it('the hint says so when the daemon lists no mount for the directory', async () => {
    const r = await checkDataPath(inContainer('no', {}, { Mounts: [{ Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock' }] }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toMatch(/no mount of this container/)
  })

  it('a garbage inspect answer is only a missing hint', async () => {
    const r = await checkDataPath(inContainer('no', {}, { Mounts: [null, 'x', 7, { Source: 4, Destination: DATA }] } as unknown as InspectedContainer))
    expect(r.status).toBe('mismatch')
  })

  it('a probed directory below the root that is not seen is a mismatch (symlinked or nested mount)', async () => {
    const r = await checkDataPath(inContainer({ [DATA]: 'yes', [`${DATA}/projects`]: 'no' }))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(`${DATA}/projects`)
  })

  it('unverified (not a mismatch) when the daemon cannot say', async () => {
    const r = await checkDataPath(inContainer('unknown'))
    expect(r.status).toBe('unverified')
    expect(r.message).toContain(DATA)
  })

  it('a probe that throws or answers nonsense is unverified, not a crash and not ok', async () => {
    const throwing = inContainer('yes')
    throwing.hostSees = async () => {
      throw new Error('socket hang up')
    }
    expect((await checkDataPath(throwing)).status).toBe('unverified')
    const nonsense = inContainer('yes')
    nonsense.hostSees = async () => 'maybe' as unknown as HostSees
    expect((await checkDataPath(nonsense)).status).toBe('unverified')
  })

  it('"no" wins over "unknown": one directory proven wrong is a mismatch', async () => {
    const r = await checkDataPath(inContainer({ [DATA]: 'unknown', [`${DATA}/projects`]: 'no' }))
    expect(r.status).toBe('mismatch')
  })

  it('the container id, the /etc files and the inspect answer do not decide', async () => {
    for (const inspected of [{ Mounts: [{ Type: 'bind', Source: DATA, Destination: DATA }] }, { Mounts: [] }, new Error('x')]) {
      expect((await checkDataPath(inContainer('no', {}, inspected))).status).toBe('mismatch')
      expect((await checkDataPath(inContainer('yes', {}, inspected))).status).toBe('ok')
    }
    const d = inContainer('yes')
    d.hostname = () => 'custom-hostname'
    d.readFile = () => '1 2 0:3 / / rw - overlay overlay rw\n'
    expect((await checkDataPath(d)).status).toBe('ok')
  })

  it('not in a container: ok without asking the daemon anything', async () => {
    const d = inContainer('no')
    d.exists = () => false
    d.readFile = () => '1 2 0:3 / / rw - overlay overlay rw\n'
    expect(await checkDataPath(d)).toMatchObject({ status: 'ok', reason: 'not-in-container' })
    expect(d.asked).toEqual([])
  })

  it("a container is recognised from Docker's own files in mountinfo when there is no /.dockerenv", async () => {
    const d = inContainer('no')
    d.exists = () => false
    expect((await checkDataPath(d)).status).toBe('mismatch')
  })

  it('DATA_PATH_GUARD_DISABLED switches the guard off (1 or true)', async () => {
    for (const v of ['1', 'true']) {
      const d = inContainer('no', { DATA_PATH_GUARD_DISABLED: v })
      expect(await checkDataPath(d)).toMatchObject({ status: 'ok', reason: 'disabled' })
      expect(d.asked).toEqual([])
    }
  })

  it('outside production the directory the panel really uses is probed (not the DATA_PATH it ignores)', async () => {
    const d = inContainer('no', { SUPABASE_MULTITENANT_MODE: undefined })
    const r = await checkDataPath(d)
    expect(r.status).toBe('mismatch')
    expect(d.asked).toEqual([path.join(process.cwd(), 'supabase-projects')])
  })

  it('a relative DATA_PATH is refused without asking the daemon', async () => {
    for (const DATA_PATH of ['data', './data', 'relative/dir']) {
      const d = inContainer('yes', { DATA_PATH })
      expect((await checkDataPath(d)).status, DATA_PATH).toBe('mismatch')
      expect(d.asked).toEqual([])
    }
  })

  it('a hostile DATA_PATH never passes by itself (whitespace, newline, .., NUL) when the host does not see it', async () => {
    for (const DATA_PATH of ['/srv/smt ', '/srv/smt\n', ' /srv/smt', '/srv/smt/../other', '/srv/smt\0']) {
      const d = inContainer('no', { DATA_PATH })
      expect((await checkDataPath(d)).status, JSON.stringify(DATA_PATH)).not.toBe('ok')
    }
  })

  it('DATA_PATH=/ is probed like any other directory', async () => {
    const d = inContainer('no', { DATA_PATH: '/' })
    expect((await checkDataPath(d)).status).toBe('mismatch')
    expect(d.asked).toContain('/')
  })

  it('probes the given directory (a compose dir) instead of the defaults', async () => {
    const d = inContainer('yes')
    await checkDataPath(d, [`${DATA}/projects/demo/docker`])
    expect(d.asked).toEqual([`${DATA}/projects/demo/docker`])
  })

  it('a relative directory handed in by a caller is a mismatch', async () => {
    const d = inContainer('yes')
    const r = await checkDataPath(d, ['projects/demo'])
    expect(r.status).toBe('mismatch')
    expect(d.asked).toEqual([])
  })
})

describe('assertDataPath / verifyDataPathAtStartup', () => {
  it('throws DataPathError naming the path on mismatch', async () => {
    const d = inContainer('no')
    await expect(assertDataPath(d)).rejects.toBeInstanceOf(DataPathError)
    await expect(assertDataPath(d)).rejects.toThrow(/\/srv\/smt/)
  })

  it('throws when it cannot verify (fails closed before a compose call)', async () => {
    await expect(assertDataPath(inContainer('unknown'))).rejects.toThrow(/could not verify/)
  })

  it('resolves when ok', async () => {
    await expect(assertDataPath(inContainer('yes'))).resolves.toMatchObject({ status: 'ok' })
  })

  it('probes the compose directory it is given', async () => {
    const d = inContainer('yes')
    await assertDataPath(d, `${DATA}/projects/p1/docker`)
    expect(d.asked).toEqual([`${DATA}/projects/p1/docker`])
  })

  it('Z1/Z4: never caches an ok: when the host changes its mounts the next compose call refuses', async () => {
    let answer: HostSees = 'yes'
    const d = inContainer('yes')
    d.hostSees = async () => answer
    await expect(assertDataPath(d)).resolves.toMatchObject({ status: 'ok' })
    answer = 'no'
    await expect(assertDataPath(d)).rejects.toBeInstanceOf(DataPathError)
    answer = 'yes'
    await expect(assertDataPath(d)).resolves.toMatchObject({ status: 'ok' })
  })

  it('startup in production: throws on a mismatch (refuses to run)', async () => {
    await expect(verifyDataPathAtStartup(inContainer('no'))).rejects.toBeInstanceOf(DataPathError)
  })

  it('startup outside production: a mismatch only warns (compose calls still refuse)', async () => {
    const warnings: string[] = []
    const d = inContainer('no', { SUPABASE_MULTITENANT_MODE: undefined })
    await expect(verifyDataPathAtStartup(d, (m) => warnings.push(m))).resolves.toBeUndefined()
    expect(warnings.join('\n')).toMatch(/not visible/)
    await expect(assertDataPath(d)).rejects.toBeInstanceOf(DataPathError)
  })

  it('startup: only warns when docker cannot be asked yet, so a daemon restart does not crash-loop the panel', async () => {
    const warnings: string[] = []
    await expect(verifyDataPathAtStartup(inContainer('unknown'), (m) => warnings.push(m))).resolves.toBeUndefined()
    expect(warnings.join('\n')).toMatch(/could not verify/)
  })

  it('startup: ok is silent', async () => {
    const warnings: string[] = []
    await verifyDataPathAtStartup(inContainer('yes'), (m) => warnings.push(m))
    expect(warnings).toEqual([])
  })
})

describe('against a real unix-socket docker API', () => {
  let dir: string
  let data: string
  let server: http.Server
  let sock: string
  let handler: http.RequestListener
  const requests: Array<{ method: string; url: string; body: string }> = []

  /** What a real daemon does with `POST /containers/create`: bind sources are checked on the host first. */
  const realisticDaemon =
    (hostHas: (source: string) => boolean): http.RequestListener =>
    (req, res) => {
      let body = ''
      req.on('data', (c) => (body += c))
      req.on('end', () => {
        requests.push({ method: req.method ?? '', url: req.url ?? '', body })
        res.setHeader('content-type', 'application/json')
        if (req.method === 'POST' && req.url === '/containers/create') {
          const source = JSON.parse(body)?.HostConfig?.Mounts?.[0]?.Source as string
          if (!hostHas(source)) {
            res.statusCode = 400
            return res.end(JSON.stringify({ message: `invalid mount config for type "bind": bind source path does not exist: ${source}` }))
          }
          res.statusCode = 404
          return res.end(JSON.stringify({ message: `No such image: ${JSON.parse(body).Image}` }))
        }
        res.statusCode = 404
        res.end('{}')
      })
    }

  const leftovers = () => fs.readdirSync(data).filter((f) => f.startsWith('.smt-guard-'))

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-dp-'))
    data = path.join(dir, 'data')
    fs.mkdirSync(data)
    sock = path.join(dir, 'docker.sock')
    requests.length = 0
    handler = realisticDaemon(() => true)
    server = http.createServer((req, res) => handler(req, res))
    await new Promise<void>((r) => server.listen(sock, r))
  })
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()))
    fs.rmSync(dir, { recursive: true, force: true })
  })

  describe('dockerHostSees', () => {
    it('yes: the host finds the file we wrote (control 400, probe 404); the file is gone afterwards', async () => {
      // A daemon that has the host path only for the file that really exists on disk.
      handler = realisticDaemon((source) => fs.existsSync(source))
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('yes')
      expect(leftovers()).toEqual([])
      expect(requests).toHaveLength(2)
      const [control, probe] = requests
      expect(control.method).toBe('POST')
      expect(control.url).toBe('/containers/create')
      const body = JSON.parse(probe.body)
      // Mounts, never Binds: Binds makes the daemon create a missing host path.
      expect(body.HostConfig.Binds).toBeUndefined()
      expect(body.HostConfig.Mounts).toHaveLength(1)
      expect(body.HostConfig.Mounts[0]).toMatchObject({ Type: 'bind', ReadOnly: true })
      expect(path.dirname(body.HostConfig.Mounts[0].Source)).toBe(data)
      expect(path.basename(body.HostConfig.Mounts[0].Source)).toMatch(/^\.smt-guard-[0-9a-f]{32}$/)
      expect(body.Image).toMatch(/\.invalid\//)
      // the control used another name
      expect(JSON.parse(control.body).HostConfig.Mounts[0].Source).not.toBe(body.HostConfig.Mounts[0].Source)
    })

    it('no: the host does not find the file (the control is refused too, then the probe)', async () => {
      handler = realisticDaemon(() => false)
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('no')
      expect(leftovers()).toEqual([])
    })

    it('201 (someone tagged our image name): counts as yes and the created container is removed', async () => {
      const calls: string[] = []
      handler = (req, res) => {
        let body = ''
        req.on('data', (c) => (body += c))
        req.on('end', () => {
          calls.push(`${req.method} ${req.url}`)
          if (req.method === 'POST') {
            const source = JSON.parse(body).HostConfig.Mounts[0].Source as string
            if (!fs.existsSync(source)) {
              res.statusCode = 400
              return res.end(JSON.stringify({ message: 'bind source path does not exist: ' + source }))
            }
            res.statusCode = 201
            return res.end(JSON.stringify({ Id: 'c'.repeat(64) }))
          }
          res.statusCode = 204
          res.end()
        })
      }
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('yes')
      expect(calls).toEqual(['POST /containers/create', 'POST /containers/create', `DELETE /containers/${'c'.repeat(64)}?force=1`])
      expect(leftovers()).toEqual([])
    })

    it('unknown when the control is not refused with 400: the daemon does not validate the way we rely on', async () => {
      handler = realisticDaemon(() => true)
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('unknown')
      expect(requests).toHaveLength(1)
      expect(leftovers()).toEqual([])
    })

    it('unknown for a 403 (socket proxy), a 400 with another text, a 500, a non-JSON page', async () => {
      for (const [status, text] of [
        [403, 'forbidden'],
        [400, '{"message":"invalid reference format"}'],
        [500, '{"message":"boom"}'],
        [200, '<html>proxy</html>'],
      ] as const) {
        handler = (_req, res) => {
          res.statusCode = status
          res.end(text)
        }
        expect(await dockerHostSees({ socketPath: sock })(data), `${status}`).toBe('unknown')
        expect(leftovers()).toEqual([])
      }
    })

    it('unknown when the probe (not the control) gets a surprise', async () => {
      let n = 0
      handler = (_req, res) => {
        res.statusCode = n++ === 0 ? 400 : 500
        res.end(n === 1 ? '{"message":"bind source path does not exist"}' : 'x')
      }
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('unknown')
      expect(leftovers()).toEqual([])
    })

    it('unknown on a daemon that never answers (timeout), file removed', async () => {
      handler = () => {}
      expect(await dockerHostSees({ socketPath: sock, timeoutMs: 100 })(data)).toBe('unknown')
      expect(leftovers()).toEqual([])
    })

    it('unknown when the daemon is down or the socket is missing, file removed', async () => {
      expect(await dockerHostSees({ socketPath: path.join(dir, 'nope.sock') })(data)).toBe('unknown')
      expect(leftovers()).toEqual([])
    })

    it('unknown for a remote DOCKER_HOST (tcp://)', async () => {
      expect(await dockerHostSees({ dockerHost: 'tcp://admin:hunter2@docker.example:2376' })(data)).toBe('unknown')
      expect(leftovers()).toEqual([])
    })

    it('unknown when an answer is huge (capped, not buffered)', async () => {
      handler = (_req, res) => {
        res.statusCode = 404
        res.end('No such image' + 'x'.repeat(200 * 1024))
      }
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('unknown')
      expect(leftovers()).toEqual([])
    })

    it('unknown when the directory is a file or not writable, and nothing is asked', async () => {
      const file = path.join(dir, 'a-file')
      fs.writeFileSync(file, '')
      expect(await dockerHostSees({ socketPath: sock })(file)).toBe('unknown')
      if (process.getuid?.() !== 0) {
        const ro = path.join(dir, 'ro')
        fs.mkdirSync(ro, { mode: 0o500 })
        expect(await dockerHostSees({ socketPath: sock })(ro)).toBe('unknown')
      }
      expect(requests).toEqual([])
    })

    it('a directory that does not exist yet is probed through its nearest existing ancestor', async () => {
      handler = realisticDaemon((source) => fs.existsSync(source))
      expect(await dockerHostSees({ socketPath: sock })(path.join(data, 'projects', 'not', 'yet'))).toBe('yes')
      const source = JSON.parse(requests[1].body).HostConfig.Mounts[0].Source as string
      expect(path.dirname(source)).toBe(data)
      expect(fs.readdirSync(data)).toEqual([])
    })

    it('a dangling symlink in the way is not a directory: probed through its parent', async () => {
      fs.symlinkSync('/nonexistent-smt-target', path.join(data, 'projects'))
      handler = realisticDaemon((source) => fs.existsSync(source))
      expect(await dockerHostSees({ socketPath: sock })(path.join(data, 'projects'))).toBe('yes')
      expect(path.dirname(JSON.parse(requests[1].body).HostConfig.Mounts[0].Source)).toBe(data)
    })

    it('a path with spaces, unicode and quote characters works and stays inside the directory', async () => {
      const odd = path.join(data, 'pröjekt æøå "x" #1 & ?')
      fs.mkdirSync(odd)
      handler = realisticDaemon((source) => fs.existsSync(source))
      expect(await dockerHostSees({ socketPath: sock })(odd)).toBe('yes')
      expect(path.dirname(JSON.parse(requests[1].body).HostConfig.Mounts[0].Source)).toBe(odd)
      expect(fs.readdirSync(odd)).toEqual([])
    })

    it('a fresh random name per call; concurrent probes do not trip over each other', async () => {
      handler = realisticDaemon((source) => fs.existsSync(source))
      const probe = dockerHostSees({ socketPath: sock })
      const out = await Promise.all([probe(data), probe(data), probe(data), probe(data)])
      expect(out).toEqual(['yes', 'yes', 'yes', 'yes'])
      const sources = requests.map((r) => JSON.parse(r.body).HostConfig.Mounts[0].Source)
      expect(new Set(sources).size).toBe(sources.length)
      expect(leftovers()).toEqual([])
    })

    it('only ever talks to /containers/create when the daemon answers as expected', async () => {
      handler = realisticDaemon((source) => fs.existsSync(source))
      await dockerHostSees({ socketPath: sock })(data)
      expect(requests.every((r) => r.method === 'POST' && r.url === '/containers/create')).toBe(true)
    })

    it('201 with a non-hex id: never builds a DELETE path from it', async () => {
      const calls: string[] = []
      handler = (req, res) => {
        let body = ''
        req.on('data', (c) => (body += c))
        req.on('end', () => {
          calls.push(`${req.method} ${req.url}`)
          const source = JSON.parse(body || '{"HostConfig":{"Mounts":[{}]}}').HostConfig.Mounts[0].Source as string
          if (!fs.existsSync(source)) {
            res.statusCode = 400
            return res.end('bind source path does not exist')
          }
          res.statusCode = 201
          res.end(JSON.stringify({ Id: '../../images/prune' }))
        })
      }
      expect(await dockerHostSees({ socketPath: sock })(data)).toBe('yes')
      expect(calls.some((c) => c.startsWith('DELETE'))).toBe(false)
    })
  })

  describe('end to end through checkDataPath', () => {
    it('Z3: a component that is a symlink the host does not have gives a mismatch', async () => {
      // The daemon (host) has the data root but not the projects dir the symlink points at.
      const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-dp-out-'))
      try {
        fs.symlinkSync(outside, path.join(data, 'projects'))
        handler = realisticDaemon((source) => path.dirname(source) === data && fs.existsSync(source))
        const d = inContainer('unknown', { DATA_PATH: data })
        d.hostSees = dockerHostSees({ socketPath: sock })
        const r = await checkDataPath(d)
        expect(r.status).toBe('mismatch')
        expect(r.message).toContain(path.join(data, 'projects'))
        expect(fs.readdirSync(outside)).toEqual([])
      } finally {
        fs.rmSync(outside, { recursive: true, force: true })
      }
    })

    it('a correct panel is ok', async () => {
      handler = realisticDaemon((source) => fs.existsSync(source))
      const d = inContainer('unknown', { DATA_PATH: data })
      d.hostSees = dockerHostSees({ socketPath: sock })
      expect((await checkDataPath(d)).status).toBe('ok')
      expect(leftovers()).toEqual([])
    })
  })

  describe('dockerInspect (hint only)', () => {
    it('GETs /containers/<id>/json and returns the parsed body', async () => {
      handler = (req, res) => {
        requests.push({ method: req.method ?? '', url: req.url ?? '', body: '' })
        res.end(JSON.stringify({ Mounts: [{ Source: DATA, Destination: DATA }] }))
      }
      const out = await dockerInspect({ socketPath: sock })(ID)
      expect(requests[0]).toMatchObject({ method: 'GET', url: `/containers/${ID}/json` })
      expect(out.Mounts).toHaveLength(1)
    })

    it('rejects an id that is not hex, before any request', async () => {
      await expect(dockerInspect({ socketPath: sock })('../../images/json')).rejects.toThrow(/container id/)
      expect(requests).toEqual([])
    })

    it('rejects a non-200 answer, a non-JSON body, an oversized body', async () => {
      handler = (_req, res) => {
        res.statusCode = 404
        res.end('{"message":"No such container"}')
      }
      await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/404/)
      handler = (_req, res) => res.end('<html>')
      await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/JSON/)
      handler = (_req, res) => res.end('x'.repeat(5 * 1024 * 1024))
      await expect(dockerInspect({ socketPath: sock })(ID)).rejects.toThrow(/too large/)
    })

    it('times out, reports a missing socket, refuses a remote DOCKER_HOST without echoing credentials', async () => {
      handler = () => {}
      await expect(dockerInspect({ socketPath: sock, timeoutMs: 100 })(ID)).rejects.toThrow(/timed out/)
      await expect(dockerInspect({ socketPath: path.join(dir, 'nope.sock') })(ID)).rejects.toThrow(/ENOENT/)
      const err = await dockerInspect({ dockerHost: 'tcp://admin:hunter2@docker.example:2376' })(ID).catch((e: Error) => e)
      expect(String((err as Error).message)).toMatch(/unix/)
      expect(String((err as Error).message)).not.toMatch(/hunter2|admin:/)
    })

    it('takes the socket from a unix:// DOCKER_HOST', async () => {
      handler = (_req, res) => res.end(JSON.stringify({ Mounts: [] }))
      expect((await dockerInspect({ dockerHost: `unix://${sock}` })(ID)).Mounts).toEqual([])
    })
  })
})
