// Reviewer acceptance, round 14 (card A). Class: a decision rests on the PANEL's stat of a path that is
// a symbolic link which dangles in the panel. realOf()/existingDir() treat such a source as "missing" and
// probe its nearest existing ancestor, but the HOST daemon follows the link text on its own filesystem
// and binds whatever the host has there. Live: ~/.cache/smt-tmp/rev-a/r14/live-r14.log (M1, M2, M4) and
// live-r14-m3.log (M3): GUARD ok, the service reads host-only data.
//
// These tests drive the REAL dockerHostSees (probe file + POST /containers/create) against a fake
// unix-socket daemon that resolves a bind source like the host does: hop by hop through the link text,
// where `hostonly/` exists on the host but not in the panel. Do not replace the daemon with a hostSees stub.
import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { checkDataPath, DataPathError, dockerHostSees, type GuardDeps } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let hostOnly: string
let sock: string
let server: http.Server

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

/** Does the HOST have `source`? It walks the link text component by component; `hostOnly` exists only there. */
function hostHas(source: string): boolean {
  let pending = source.split('/').filter(Boolean)
  let cur = '/'
  for (let hops = 0; pending.length > 0; ) {
    const next = path.posix.join(cur, pending.shift() as string)
    if (next === hostOnly || next.startsWith(`${hostOnly}/`)) return true
    let st: fs.Stats
    try {
      st = fs.lstatSync(next)
    } catch {
      return false
    }
    if (st.isSymbolicLink()) {
      if (++hops > 40) return false
      const text = fs.readlinkSync(next)
      const abs = path.posix.isAbsolute(text) ? text : path.posix.join(cur, text)
      pending = [...abs.split('/').filter(Boolean), ...pending]
      cur = '/'
      continue
    }
    cur = next
  }
  return true
}

const daemon: http.RequestListener = (req, res) => {
  let body = ''
  req.on('data', (c) => (body += c))
  req.on('end', () => {
    res.setHeader('content-type', 'application/json')
    if (req.method === 'POST' && req.url === '/containers/create') {
      const source = JSON.parse(body)?.HostConfig?.Mounts?.[0]?.Source as string
      if (!hostHas(source)) {
        res.statusCode = 400
        return res.end(JSON.stringify({ message: `invalid mount config for type "bind": bind source path does not exist: ${source}` }))
      }
      res.statusCode = 404
      return res.end(JSON.stringify({ message: 'No such image: smt.invalid/probe:none' }))
    }
    res.statusCode = 404
    res.end('{}')
  })
}

function guard(): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? `1 0 8:1 / / rw - overlay overlay rw\n3 1 8:1 ${data} ${data} rw - ext4 /dev/sda1 rw\n` : ''),
    hostSees: dockerHostSees({ socketPath: sock }),
  }
}

const call = (sources: string[]) => assertComposeBinds(dockerDir, ENV, { run: async () => config(sources), guard: guard(), warn: quiet })
const vol = (...p: string[]) => path.join(dockerDir, 'volumes', ...p)

beforeEach(async () => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r14-')))
  data = path.join(root, 'data')
  hostOnly = path.join(root, 'hostonly')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(data, 'real', 'st'), { recursive: true })
  fs.writeFileSync(path.join(data, 'real', 'x.sql'), 'select 1')
  sock = path.join(root, 'docker.sock')
  server = http.createServer(daemon)
  await new Promise<void>((r) => server.listen(sock, r))
})
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()))
  fs.rmSync(root, { recursive: true, force: true })
})

describe('r14: a link that dangles in the panel is followed by the host', () => {
  it('M1 dir source volumes/storage -> hostonly/st (absolute): refused', async () => {
    fs.symlinkSync(path.join(hostOnly, 'st'), vol('storage'))
    await expect(call([vol('storage')])).rejects.toBeInstanceOf(DataPathError)
  })

  it('M2 file source 98-webhooks.sql -> hostonly/x.sql: refused', async () => {
    fs.symlinkSync(path.join(hostOnly, 'x.sql'), vol('db', '98-webhooks.sql'))
    await expect(call([vol('db', '98-webhooks.sql')])).rejects.toBeInstanceOf(DataPathError)
  })

  it('M3 ancestor docker/volumes -> hostonly/vols, source ./volumes/storage: refused', async () => {
    fs.rmSync(path.join(dockerDir, 'volumes'), { recursive: true })
    fs.symlinkSync(path.join(hostOnly, 'vols'), path.join(dockerDir, 'volumes'))
    await expect(call([vol('storage')])).rejects.toBeInstanceOf(DataPathError)
  })

  it('M4 relative dir link volumes/storage -> ../../../../../hostonly/st: refused', async () => {
    const rel = path.posix.relative(vol(), path.join(hostOnly, 'st'))
    expect(rel.startsWith('..')).toBe(true)
    fs.symlinkSync(rel, vol('storage'))
    await expect(call([vol('storage')])).rejects.toBeInstanceOf(DataPathError)
  })

  it('M6 a dangling link deeper in the chain (volumes/storage -> data/hop, data/hop -> hostonly/st): refused', async () => {
    fs.symlinkSync(path.join(hostOnly, 'st'), path.join(data, 'hop'))
    fs.symlinkSync(path.join(data, 'hop'), vol('storage'))
    await expect(call([vol('storage')])).rejects.toBeInstanceOf(DataPathError)
  })

  it('M7 startup: the projects base is a link that dangles in the panel: not ok', async () => {
    fs.rmSync(path.join(data, 'projects'), { recursive: true })
    fs.symlinkSync(path.join(hostOnly, 'projects'), path.join(data, 'projects'))
    const r = await checkDataPath(guard())
    expect(r.status).not.toBe('ok')
  })
})

describe('r14 controls (must stay ok)', () => {
  it('plain file and plain dir in the data dir', async () => {
    fs.writeFileSync(vol('db', '98-webhooks.sql'), 'select 1')
    fs.mkdirSync(vol('storage'))
    await expect(call([vol('db', '98-webhooks.sql'), vol('storage')])).resolves.toBeUndefined()
  })

  it('a plain source that does not exist yet (Docker creates it) is probed via its ancestor', async () => {
    await expect(call([vol('storage', 'new')])).resolves.toBeUndefined()
  })

  it('links that resolve in the panel straight into the data dir', async () => {
    fs.symlinkSync(path.join(data, 'real', 'x.sql'), vol('db', '98-webhooks.sql'))
    fs.symlinkSync(path.join(data, 'real', 'st'), vol('storage'))
    await expect(call([vol('db', '98-webhooks.sql'), vol('storage')])).resolves.toBeUndefined()
  })

  it('startup with a projects base that does not exist yet', async () => {
    fs.rmSync(path.join(data, 'projects'), { recursive: true })
    const r = await checkDataPath(guard())
    expect(r.status).toBe('ok')
  })
})
