// Reviewer acceptance, round 13 (card A). Class: the guard probes where the PANEL resolves a symlinked
// bind source (realpath in the container), but the host daemon resolves the link text on the HOST,
// hop by hop. When a hop goes through a path that exists only in the panel (or differs on the host)
// and the chain ends inside the data dirs again, the probe of the end point says "yes" while the host
// follows the link into nothing. Live: ~/.cache/smt-tmp/rev-a/r13/live-r13.log (L1-L3).
//
// Seams used: assertComposeBinds(dockerDir, env, { run, guard, warn }); GuardDeps.hostSees; a real
// filesystem for symlinks. `ghost` stands for a directory the host does not have.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let ghost: string
let real: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const run = (json: string) => async () => json
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

const MOUNTS = () => `1 0 8:1 / / rw - overlay overlay rw\n3 1 8:1 ${data} ${data} rw - ext4 /dev/sda1 rw\n`

function guard(hostView: (dir: string) => HostSees, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? MOUNTS() : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}
/**
 * Answers like the HOST daemon would for whatever directory the guard asks about: it walks the path
 * component by component on the shared filesystem, following symlinks by their link text, but the
 * host has no `ghost` (it exists only in the panel). Implementation-agnostic: a guard that asks
 * about the lexical source, a hop, or a resolved path all get the host's answer.
 */
function hostWithoutGhost(dir: string): HostSees {
  let pending = dir.split('/').filter(Boolean)
  let cur = '/'
  for (let hops = 0; pending.length > 0; ) {
    const next = path.posix.join(cur, pending.shift() as string)
    if (next === ghost || next.startsWith(`${ghost}/`)) return 'no'
    let st: fs.Stats
    try {
      st = fs.lstatSync(next)
    } catch {
      // not there yet: the real probe asks about the nearest existing ancestor, which the walk reached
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

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r13-')))
  data = path.join(root, 'data')
  ghost = path.join(root, 'ghost')
  real = path.join(data, 'real')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(real, 'st'), { recursive: true })
  fs.mkdirSync(path.join(real, 'vols', 'db'), { recursive: true })
  fs.writeFileSync(path.join(real, 'x.sql'), 'select 1')
  fs.writeFileSync(path.join(real, 'vols', 'db', 'w.sql'), 'select 1')
  // `ghost` exists in this (panel) filesystem only: a link back into the data dir.
  fs.symlinkSync(real, ghost)
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('R13-1 a symlink chain that leaves the data dirs and comes back', () => {
  it('L1 DIR source -> ghost/st -> data/real/st: refused (the host has no ghost)', async () => {
    const src = path.join(dockerDir, 'volumes', 'storage')
    fs.symlinkSync(path.join(ghost, 'st'), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('L2 FILE source -> ghost/x.sql -> data/real/x.sql: refused', async () => {
    const src = path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')
    fs.symlinkSync(path.join(ghost, 'x.sql'), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('L3 an ANCESTOR of the source (volumes) -> ghost/vols: refused', async () => {
    const vols = path.join(dockerDir, 'volumes')
    fs.rmSync(vols, { recursive: true })
    fs.symlinkSync(path.join(ghost, 'vols'), vols)
    const src = path.join(vols, 'db', 'w.sql')
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('L4 a source that does not exist yet below a ghost-linked ancestor: refused', async () => {
    const vols = path.join(dockerDir, 'volumes')
    fs.rmSync(vols, { recursive: true })
    fs.symlinkSync(path.join(ghost, 'vols'), vols)
    const src = path.join(vols, 'db', 'data')
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('L5 the compose DIR itself reached through a ghost hop is caught for its bind sources too', async () => {
    // projects/acme/docker/volumes/storage -> ../../../real/st is fine; but a two-hop chain via ghost is not
    const src = path.join(dockerDir, 'volumes', 'storage')
    fs.symlinkSync(path.join(ghost, '..', 'ghost', 'st'), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })
})

describe('R13 controls: chains the host resolves the same way stay ok', () => {
  it('C1 an absolute link straight into the data dir -> ok', async () => {
    const src = path.join(dockerDir, 'volumes', 'storage')
    fs.symlinkSync(path.join(real, 'st'), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).resolves.toBeUndefined()
  })

  it('C2 a relative link inside the data dir -> ok', async () => {
    const src = path.join(dockerDir, 'volumes', 'storage')
    fs.symlinkSync(path.relative(path.dirname(src), path.join(real, 'st')), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).resolves.toBeUndefined()
  })

  it('C3 a link through a hop the host DOES see -> ok', async () => {
    const seen = path.join(root, 'seen')
    fs.symlinkSync(real, seen)
    const src = path.join(dockerDir, 'volumes', 'storage')
    fs.symlinkSync(path.join(seen, 'st'), src)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).resolves.toBeUndefined()
  })

  it('C4 a plain dir source with no link -> ok', async () => {
    const src = path.join(dockerDir, 'volumes', 'db')
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([src])), guard: guard(hostWithoutGhost), warn: quiet })
    ).resolves.toBeUndefined()
  })
})
