// Round 11, finding 1: the guard probes every bind source compose will resolve, not only the compose dir.
//
// Coverage inventory (one test each below):
//   services.*.volumes type bind ........ "a service bind"
//   top-level volumes driver_opts bind .. "a named volume that is a bind through driver_opts"
//   configs.*.file / secrets.*.file ..... "configs and secrets files"
//   named / tmpfs / anonymous volumes ... "not host paths: nothing probed"
//   source forms: file, not yet existing, absolute inside the data dirs, absolute outside, '..' escape,
//                 dangling symlink, relative (never produced by compose config)
//   host views (per directory the host daemon is asked about), at <dir>/volumes AND <dir>/volumes/db:
//                 wrong bind, tmpfs, symlink that only resolves in the container, host mount after start
//   failure modes: config cannot be resolved, host unknown, too many directories, daemon says no
import * as fs from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  MAX_BIND_DIRS,
  assertComposeBinds,
  bindDirsToProbe,
  bindSourcesFromConfig,
  planBindChecks,
} from '../src/lib/compose-binds'
import { DataPathError, dockerHostSees, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string

/** A resolved compose configuration binding the given sources (what `docker compose config --format json` prints). */
const config = (sources: string[], extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } },
    ...extra,
  })

/** What the host daemon sees: `hostView(dir)` says whether a file written into `dir` shows up at that path on the host. */
function guardDeps(hostView: (dir: string) => HostSees, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: () => '',
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}

const quiet = () => undefined
const ENV = {} as NodeJS.ProcessEnv

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-binds-')))
  data = path.join(root, 'data')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'storage'), { recursive: true })
  fs.writeFileSync(path.join(dockerDir, 'volumes', 'db', 'webhooks.sql'), 'select 1')
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

const run = (json: string) => async () => json

describe('bindSourcesFromConfig: every host path the daemon will resolve', () => {
  it('a service bind', () => {
    expect(bindSourcesFromConfig(JSON.parse(config(['/a/b', '/c/d'])))).toEqual(['/a/b', '/c/d'])
  })

  it('a named volume that is a bind through driver_opts', () => {
    const c = { volumes: { pgdata: { driver_opts: { type: 'none', o: 'bind', device: '/srv/pg' } }, other: { driver_opts: { o: 'rw,bind', device: '/srv/o' } } } }
    expect(bindSourcesFromConfig(c)).toEqual(['/srv/pg', '/srv/o'])
  })

  it('a driver_opts volume that is not a bind is not a host path', () => {
    expect(bindSourcesFromConfig({ volumes: { nfs: { driver_opts: { type: 'nfs', o: 'addr=1.2.3.4', device: ':/x' } } } })).toEqual([])
  })

  it('configs and secrets files', () => {
    const c = { configs: { c1: { file: '/etc/c1' }, inline: { content: 'x' } }, secrets: { s1: { file: '/etc/s1' }, env: { environment: 'X' } } }
    expect(bindSourcesFromConfig(c)).toEqual(['/etc/c1', '/etc/s1'])
  })

  it('named, tmpfs and anonymous volumes are not host paths: nothing probed', () => {
    const c = {
      services: {
        a: { volumes: [{ type: 'volume', source: 'named', target: '/n' }, { type: 'tmpfs', target: '/t' }, { type: 'volume', target: '/anon' }] },
      },
    }
    expect(bindSourcesFromConfig(c)).toEqual([])
  })

  it('duplicates collapse, and junk shapes never throw', () => {
    expect(bindSourcesFromConfig(JSON.parse(config(['/a', '/a'])))).toEqual(['/a'])
    for (const junk of [null, 7, 'x', [], {}, { services: null }, { services: { a: null } }, { services: { a: { volumes: 'x' } } }, { services: { a: { volumes: [null, 3, { type: 'bind' }, { type: 'bind', source: 4 }] } } }, { volumes: { v: null } }, { configs: { c: 5 } }]) {
      expect(bindSourcesFromConfig(junk)).toEqual([])
    }
  })
})

describe('bindDirsToProbe: which directory the host is asked about', () => {
  const roots = () => [data, path.join(data, 'projects'), dockerDir]

  it('a directory source is probed itself', () => {
    expect(bindDirsToProbe([path.join(dockerDir, 'volumes', 'storage')], roots())).toEqual([path.join(dockerDir, 'volumes', 'storage')])
  })

  it('a file source is probed through its parent directory', () => {
    expect(bindDirsToProbe([path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')], roots())).toEqual([path.join(dockerDir, 'volumes', 'db')])
  })

  it('a source that does not exist yet is passed on as it is (the guard walks up to the nearest existing ancestor)', () => {
    const missing = path.join(dockerDir, 'volumes', 'db', 'data')
    expect(bindDirsToProbe([missing], roots())).toEqual([missing])
  })

  it('a dangling symlink source is not probed: it is refused (the host follows the link text)', () => {
    const link = path.join(dockerDir, 'volumes', 'link')
    fs.symlinkSync('/nonexistent-smt-target', link)
    expect(bindDirsToProbe([link], roots())).toEqual([])
    expect(planBindChecks([link], roots(), []).refusals).toHaveLength(1)
  })

  it('many sources in one directory give one probe', () => {
    const files = ['a.sql', 'b.sql', 'c.sql'].map((f) => path.join(dockerDir, 'volumes', 'db', f))
    for (const f of files) fs.writeFileSync(f, '')
    expect(bindDirsToProbe(files, roots())).toEqual([path.join(dockerDir, 'volumes', 'db')])
  })

  it('an absolute source outside every data directory is not probed (a host path the operator chose)', () => {
    expect(bindDirsToProbe(['/var/run/docker.sock', '/etc/localtime'], roots())).toEqual([])
  })

  it('a source that escapes the data directories with .. is outside, not probed as if inside', () => {
    const escape = path.join(dockerDir, '..', '..', '..', '..', 'elsewhere')
    expect(bindDirsToProbe([escape], roots())).toEqual([])
    const inwards = path.join(dockerDir, 'volumes', '..', 'volumes', 'storage')
    expect(bindDirsToProbe([inwards], roots())).toEqual([path.join(dockerDir, 'volumes', 'storage')])
  })

  it('a sibling directory that merely shares a name prefix is not inside', () => {
    expect(bindDirsToProbe([`${data}-other/x`], roots())).toEqual([])
  })

  it('a relative source is kept so the guard refuses it', () => {
    expect(bindDirsToProbe(['volumes/db'], roots())).toEqual(['volumes/db'])
  })
})

describe('assertComposeBinds: the host must see every bind source directory', () => {
  const sources = () => [
    path.join(dockerDir, 'volumes', 'db', 'webhooks.sql'),
    path.join(dockerDir, 'volumes', 'db', 'data'),
    path.join(dockerDir, 'volumes', 'storage'),
  ]
  const view = (hidden: string[]) => (dir: string): HostSees => (hidden.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes')

  it('control: a host that sees everything lets the call through, and asks about each distinct directory once', async () => {
    const asked: string[] = []
    await assertComposeBinds(dockerDir, ENV, { run: run(config(sources())), guard: guardDeps(() => 'yes', asked), warn: quiet })
    expect(asked.sort()).toEqual([path.join(dockerDir, 'volumes', 'db'), path.join(dockerDir, 'volumes', 'db', 'data'), path.join(dockerDir, 'volumes', 'storage')].sort())
  })

  // The same four host views as the live cases B1-B4, each one level down and two levels down.
  // From the panel's side they all look alike: the host does not find the file the panel wrote.
  const views: Array<[string, string]> = [
    ['B1 a different bind mounted over it', 'volumes'],
    ['B2 a tmpfs mounted over it', 'volumes/db'],
    ['B3 a symlink that only resolves inside the container', 'volumes'],
    ['B4 a host mount that appeared after the panel started', 'volumes/db'],
    ['B1 a different bind mounted over it', 'volumes/db'],
    ['B2 a tmpfs mounted over it', 'volumes'],
    ['B3 a symlink that only resolves inside the container', 'volumes/db'],
    ['B4 a host mount that appeared after the panel started', 'volumes'],
  ]
  for (const [label, where] of views) {
    it(`${label}, at <dir>/${where}: the call is refused and both paths are named`, async () => {
      const hidden = path.join(dockerDir, where)
      const err = await assertComposeBinds(dockerDir, ENV, { run: run(config(sources())), guard: guardDeps(view([hidden])), warn: quiet }).catch((e) => e)
      expect(err).toBeInstanceOf(DataPathError)
      expect(err.message).toContain('not visible to the host Docker daemon')
      expect(err.message).toContain(hidden)
    })
  }

  it('a file source: only its directory not being seen refuses', async () => {
    const dir = path.join(dockerDir, 'volumes', 'db')
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(config([path.join(dir, 'webhooks.sql')])), guard: guardDeps(view([dir])), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
  })

  it('a source that does not exist yet (the db data dir): its nearest existing ancestor is what is asked', async () => {
    const asked: string[] = []
    await assertComposeBinds(dockerDir, ENV, { run: run(config([path.join(dockerDir, 'volumes', 'db', 'data')])), guard: guardDeps(() => 'yes', asked), warn: quiet })
    expect(asked).toEqual([path.join(dockerDir, 'volumes', 'db', 'data')])
  })

  it('an absolute source inside the projects base but in another project is probed too', async () => {
    const other = path.join(data, 'projects', 'other', 'docker', 'volumes')
    fs.mkdirSync(other, { recursive: true })
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(config([other])), guard: guardDeps(view([other])), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
  })

  it('an absolute source outside the data directories is not probed and does not refuse', async () => {
    const asked: string[] = []
    await assertComposeBinds(dockerDir, ENV, { run: run(config(['/var/run/docker.sock'])), guard: guardDeps(() => 'no', asked), warn: quiet })
    expect(asked).toEqual([])
  })

  it('a source escaping with .. is judged by where it really points', async () => {
    const inside = path.join(dockerDir, 'volumes', '..', 'volumes', 'storage')
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(config([inside])), guard: guardDeps(view([path.join(dockerDir, 'volumes', 'storage')])), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
    const asked: string[] = []
    await assertComposeBinds(dockerDir, ENV, { run: run(config([path.join(dockerDir, '..', '..', '..', '..', 'x')])), guard: guardDeps(() => 'no', asked), warn: quiet })
    expect(asked).toEqual([])
  })

  it('a named volume that is a bind through driver_opts is probed', async () => {
    const pg = path.join(dockerDir, 'volumes', 'db')
    const json = JSON.stringify({ volumes: { pgdata: { driver_opts: { o: 'bind', device: pg } } } })
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(json), guard: guardDeps(view([pg])), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
  })

  it('configs and secrets files are probed', async () => {
    const f = path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')
    const json = JSON.stringify({ configs: { c: { file: f } }, secrets: { s: { file: path.join(dockerDir, 'volumes', 'storage', 'x') } } })
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(json), guard: guardDeps(view([path.join(dockerDir, 'volumes', 'storage')])), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
  })

  it('named, tmpfs and anonymous volumes ask the host nothing', async () => {
    const asked: string[] = []
    const json = JSON.stringify({ services: { a: { volumes: [{ type: 'volume', source: 'n', target: '/n' }, { type: 'tmpfs', target: '/t' }] } } })
    await assertComposeBinds(dockerDir, ENV, { run: run(json), guard: guardDeps(() => 'no', asked), warn: quiet })
    expect(asked).toEqual([])
  })

  it('a host that cannot be asked (unknown) refuses: fail closed', async () => {
    const err = await assertComposeBinds(dockerDir, ENV, { run: run(config(sources())), guard: guardDeps(() => 'unknown'), warn: quiet }).catch((e) => e)
    expect(err).toBeInstanceOf(DataPathError)
    expect(err.message).toMatch(/could not verify/)
  })

  it('more distinct directories than any real project has are refused, not probed one by one', async () => {
    const many = Array.from({ length: MAX_BIND_DIRS + 1 }, (_, i) => {
      const d = path.join(dockerDir, 'volumes', `d${i}`)
      fs.mkdirSync(d)
      return d
    })
    const asked: string[] = []
    const err = await assertComposeBinds(dockerDir, ENV, { run: run(config(many)), guard: guardDeps(() => 'yes', asked), warn: quiet }).catch((e) => e)
    expect(err).toBeInstanceOf(DataPathError)
    expect(asked).toEqual([])
  })

  it('a compose file that cannot be resolved (broken YAML, missing required variable) is not probed and warns: compose stops on it by itself', async () => {
    const warnings: string[] = []
    const failing = async () => {
      throw Object.assign(new Error('error while interpolating services.a.volumes.[]: required variable NOPE is missing a value'), { code: 1 })
    }
    await assertComposeBinds(dockerDir, ENV, { run: failing, guard: guardDeps(() => 'no'), warn: (m) => warnings.push(m) })
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain('NOPE')
    expect(warnings).toHaveLength(1)
    // a successful run whose output is not a JSON object is not 'compose rejected the file': refused
    await expect(assertComposeBinds(dockerDir, ENV, { run: run('not json'), guard: guardDeps(() => 'no'), warn: (m) => warnings.push(m) })).rejects.toBeInstanceOf(DataPathError)
  })

  it('a relative source is refused without asking the daemon', async () => {
    // compose config never prints one, but a runner that did must not make the guard resolve it against the host cwd
    const asked: string[] = []
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(config(['volumes/db'])), guard: guardDeps(() => 'yes', asked), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
    expect(asked).toEqual([])
  })

  it('probes again on every call: nothing is cached (host mount after start, B4)', async () => {
    let hidden = false
    const deps = { run: run(config(sources())), guard: guardDeps((dir) => (hidden && dir === path.join(dockerDir, 'volumes', 'db') ? 'no' : 'yes')), warn: quiet }
    await assertComposeBinds(dockerDir, ENV, deps)
    hidden = true
    await expect(assertComposeBinds(dockerDir, ENV, deps)).rejects.toBeInstanceOf(DataPathError)
  })

  it('a project with no bind sources at all passes without a probe', async () => {
    const asked: string[] = []
    await assertComposeBinds(dockerDir, ENV, { run: run(JSON.stringify({ services: { a: { image: 'x' } } })), guard: guardDeps(() => 'no', asked), warn: quiet })
    expect(asked).toEqual([])
  })
})

describe('end to end with the real probe against a daemon that resolves bind sources on a different "host" tree', () => {
  let server: http.Server
  let sock: string
  let hostHas: (source: string) => boolean

  beforeEach(async () => {
    sock = path.join(root, 'docker.sock')
    server = http.createServer((req, res) => {
      let body = ''
      req.on('data', (c) => (body += c))
      req.on('end', () => {
        res.setHeader('content-type', 'application/json')
        const source = JSON.parse(body || '{}')?.HostConfig?.Mounts?.[0]?.Source as string
        if (!hostHas(source)) {
          res.statusCode = 400
          return res.end(JSON.stringify({ message: `invalid mount config for type "bind": bind source path does not exist: ${source}` }))
        }
        res.statusCode = 404
        res.end(JSON.stringify({ message: 'No such image: x' }))
      })
    })
    await new Promise<void>((r) => server.listen(sock, r))
  })
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()))
  })

  const guard = (): GuardDeps => ({
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: () => '',
    hostSees: dockerHostSees({ socketPath: sock }),
  })
  const bindsOf = () => config([path.join(dockerDir, 'volumes', 'db', 'webhooks.sql'), path.join(dockerDir, 'volumes', 'storage')])

  it('B0 control: the host has the same tree', async () => {
    hostHas = (s) => fs.existsSync(s)
    await assertComposeBinds(dockerDir, ENV, { run: run(bindsOf()), guard: guard(), warn: quiet })
  })

  it('B1/B2/B4 the host has everything except what is below <dir>/volumes: refused, and no probe file is left behind', async () => {
    const below = path.join(dockerDir, 'volumes')
    hostHas = (s) => fs.existsSync(s) && !s.startsWith(`${below}/`)
    await expect(assertComposeBinds(dockerDir, ENV, { run: run(bindsOf()), guard: guard(), warn: quiet })).rejects.toBeInstanceOf(DataPathError)
    const left = (d: string): string[] => fs.readdirSync(d).filter((f) => f.startsWith('.smt-guard-'))
    expect([...left(dockerDir), ...left(below), ...left(path.join(below, 'db')), ...left(path.join(below, 'storage'))]).toEqual([])
  })
})
