// Round 13 class: no verdict may rest on the panel's own path resolution. The host daemon follows the
// link TEXT on its own filesystem, hop by hop, so every directory the host walks is probed by its
// lexical name. One test per cell: source kind (dir, file, missing) x link shape (absolute, relative,
// leading `..`, `..` after a component, chain of links, link to a dir, loop, long chain, ancestor)
// x host view (host has the hop / does not have it / has it as another dir).
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds, planBindChecks } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let ghost: string
let real: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

/** The host walks the link text component by component; `missing` directories do not exist there. */
function host(missing: string[], swapped: Record<string, string> = {}) {
  return (dir: string): HostSees => {
    let pending = dir.split('/').filter(Boolean)
    let cur = '/'
    for (let hops = 0; pending.length > 0; ) {
      const next = path.posix.join(cur, pending.shift() as string)
      if (missing.some((m) => next === m || next.startsWith(`${m}/`))) return 'no'
      if (swapped[next]) return 'no'
      let st: fs.Stats
      try {
        st = fs.lstatSync(next)
      } catch {
        return 'yes'
      }
      if (st.isSymbolicLink()) {
        if (++hops > 40) return 'no'
        const target = fs.readlinkSync(next)
        const abs = path.posix.isAbsolute(target) ? target : path.posix.join(cur, target)
        pending = [...abs.split('/').filter(Boolean), ...pending]
        cur = '/'
        continue
      }
      cur = next
    }
    return 'yes'
  }
}

function guard(hostView: (dir: string) => HostSees, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? `1 0 8:1 / / rw - overlay overlay rw\n3 1 8:1 ${data} ${data} rw - ext4 /dev/sda1 rw\n` : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}

const call = (sources: string[], view: (dir: string) => HostSees, asked: string[] = []) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => config(sources), guard: guard(view, asked), warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r13c-')))
  data = path.join(root, 'data')
  ghost = path.join(root, 'ghost')
  real = path.join(data, 'real')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(real, 'st'), { recursive: true })
  fs.writeFileSync(path.join(real, 'x.sql'), 'select 1')
  fs.symlinkSync(real, ghost)
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

const vol = (...p: string[]) => path.join(dockerDir, 'volumes', ...p)

describe('dir source: the lexical name is what the host is asked about', () => {
  it('the lexical source and its resolved place are both asked', async () => {
    fs.symlinkSync(path.join(real, 'st'), vol('storage'))
    const asked: string[] = []
    await call([vol('storage')], host([]), asked)
    expect(asked).toContain(vol('storage'))
    expect(asked).toContain(path.join(real, 'st'))
  })

  it('a link to a dir via a ghost hop: refused', async () => {
    fs.symlinkSync(path.join(ghost, 'st'), vol('storage'))
    await expect(call([vol('storage')], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a relative link through a ghost hop that is a sibling link: refused', async () => {
    fs.symlinkSync(path.join('..', '..', '..', '..', '..', 'ghost', 'st'), vol('storage'))
    await expect(call([vol('storage')], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a chain of two links, the first hop through a ghost: refused', async () => {
    fs.symlinkSync(path.join(ghost, 'st'), vol('hop'))
    fs.symlinkSync(vol('hop'), vol('storage'))
    await expect(call([vol('storage')], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a hop that is another directory on the host (the service would read other data): refused', async () => {
    fs.symlinkSync(path.join(ghost, 'st'), vol('storage'))
    await expect(call([vol('storage')], host([], { [ghost]: 'other' }))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a link that goes inside the data dirs by link text the host also has: ok', async () => {
    fs.symlinkSync(path.join(real, 'st'), vol('storage'))
    await expect(call([vol('storage')], host([ghost]))).resolves.toBeUndefined()
  })

  it('an ancestor below the compose dir linked through a ghost: refused', async () => {
    fs.rmSync(vol(), { recursive: true })
    fs.symlinkSync(path.join(ghost, 'st'), vol())
    await expect(call([vol('storage')], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a loop does not crash and never gives ok through a hop the host cannot walk', async () => {
    fs.symlinkSync(vol('b'), vol('a'))
    fs.symlinkSync(vol('a'), vol('b'))
    await expect(call([vol('a')], host([]))).rejects.toBeInstanceOf(DataPathError)
  })
})

describe('missing source: the nearest existing ancestor is probed by its lexical name', () => {
  it('below a ghost-linked ancestor: refused', async () => {
    fs.rmSync(vol(), { recursive: true })
    fs.symlinkSync(path.join(ghost, 'st'), vol())
    await expect(call([vol('db', 'data')], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('below a plain dir: ok', async () => {
    await expect(call([vol('db', 'data')], host([ghost]))).resolves.toBeUndefined()
  })
})

describe('file source: every hop of the file itself is probed by its link text', () => {
  const file = () => vol('db', 'w.sql')

  it('a file link straight to a file inside the data dirs: ok', async () => {
    fs.symlinkSync(path.join(real, 'x.sql'), file())
    await expect(call([file()], host([ghost]))).resolves.toBeUndefined()
  })

  it('a file link through a ghost directory: refused', async () => {
    fs.symlinkSync(path.join(ghost, 'x.sql'), file())
    await expect(call([file()], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a chain file -> link -> link -> file, the middle hop through a ghost: refused', async () => {
    fs.symlinkSync(path.join(ghost, 'x.sql'), path.join(real, 'mid.sql'))
    fs.symlinkSync(path.join(real, 'mid.sql'), file())
    await expect(call([file()], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a chain through relative links, all inside the data dirs: ok', async () => {
    fs.symlinkSync('../../../../../real/x.sql', path.join(dockerDir, 'volumes', 'hop.sql'))
    fs.symlinkSync('../hop.sql', file())
    await expect(call([file()], host([ghost]))).resolves.toBeUndefined()
  })

  it('an ancestor of the file linked through a ghost: refused', async () => {
    fs.rmSync(vol('db'), { recursive: true })
    fs.mkdirSync(path.join(real, 'db'))
    fs.writeFileSync(path.join(real, 'db', 'w.sql'), 'x')
    fs.symlinkSync(path.join(ghost, 'db'), vol('db'))
    await expect(call([file()], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('link text with `..` after a path component cannot be proven: refused', () => {
    fs.symlinkSync(`${path.join(real, 'st')}/../x.sql`, file())
    const plan = planBindChecks([file()], [data, dockerDir], [])
    expect(plan.refusals.join('\n')).toContain('parent directory')
  })

  it('a long chain of links is refused, not followed forever', () => {
    let prev = path.join(real, 'x.sql')
    for (let i = 0; i < 45; i++) {
      const next = path.join(real, `l${i}.sql`)
      fs.symlinkSync(prev, next)
      prev = next
    }
    fs.symlinkSync(prev, file())
    const plan = planBindChecks([file()], [data, dockerDir], [])
    expect(plan.refusals.join('\n')).toContain('too many symbolic links')
  })

  it('a file link loop is refused, no crash', () => {
    fs.symlinkSync(vol('db', 'b.sql'), vol('db', 'a.sql'))
    fs.symlinkSync(vol('db', 'a.sql'), vol('db', 'b.sql'))
    const plan = planBindChecks([vol('db', 'a.sql')], [data, dockerDir], [])
    expect(plan.refusals.join('\n')).toContain('too many symbolic links')
  })

  it('a dangling file link is probed by its directory and does not crash', async () => {
    fs.symlinkSync(path.join(ghost, 'nothing.sql'), file())
    await expect(call([file()], host([ghost]))).rejects.toBeInstanceOf(DataPathError)
  })
})

describe('own mounts below a linked dir source are probed by the lexical name too', () => {
  it('the mount path under the link text is asked about', () => {
    fs.symlinkSync(path.join(real, 'st'), vol('storage'))
    fs.mkdirSync(path.join(real, 'st', 'stub'))
    const plan = planBindChecks([vol('storage')], [data, dockerDir], [path.join(real, 'st', 'stub')])
    expect(plan.dirs).toContain(path.join(real, 'st', 'stub'))
    expect(plan.dirs).toContain(vol('storage', 'stub'))
  })
})
