// Reviewer acceptance, round 16 (card A). Class: a containment decision ("is p below root?") made by a
// string test on path.relative: `inside()` in compose-binds.ts returns false when the relative path
// STARTS WITH '..', which is also true for a child whose NAME starts with two dots (`..tmp`, `..cache`).
// Such a child counts as outside: an own mount below a bind source is never probed, and a source below
// a root is skipped as the operator's host path (no probe, no dangling-link refusal).
// Live: ~/.cache/smt-tmp/rev-a/r16/live-r16-d5.log (own tmpfs at volumes/storage/..tmp: GUARD ok, the
// panel's write is invisible to the service; the same at volumes/storage/tmp: refused).
//
// Do not change the stubs. Only `..` as a whole path segment means "above".
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let hostOnly: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

function mountinfo(extra: Array<{ point: string; fstype?: string }> = []): string {
  return (
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
      `3 1 8:1 ${data} ${data} rw,relatime - ext4 /dev/sda1 rw`,
      ...extra.map((m, i) => `${10 + i} 3 0:9${i} / ${m.point} rw,relatime - ${m.fstype ?? 'tmpfs'} tmpfs rw`),
    ].join('\n') + '\n'
  )
}

function guard(hostView: (dir: string) => HostSees, mounts = mountinfo(), asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}
/** The host does not see `hidden` (or anything below it). */
const sees = (...hidden: string[]) => (dir: string): HostSees =>
  hidden.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes'
const all = (): HostSees => 'yes'
const vol = (...p: string[]) => path.join(dockerDir, 'volumes', ...p)
const call = (sources: string[], g: GuardDeps) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => config(sources), guard: g, warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r16-')))
  data = path.join(root, 'data')
  hostOnly = path.join(root, 'hostonly')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(vol('storage', '..tmp'), { recursive: true })
  fs.mkdirSync(vol('storage', 'tmp'), { recursive: true })
  fs.writeFileSync(vol('storage', '..x'), 'file')
  fs.writeFileSync(vol('storage', 'x'), 'file')
  fs.mkdirSync(path.join(hostOnly, 'st'), { recursive: true })
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r16: a name that starts with two dots is below its parent, not above it', () => {
  it('control: an own tmpfs at volumes/storage/tmp the host does not see is refused', async () => {
    const mounts = mountinfo([{ point: vol('storage', 'tmp') }])
    await expect(call([vol('storage')], guard(sees(vol('storage', 'tmp')), mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('D5 an own tmpfs at volumes/storage/..tmp the host does not see is refused', async () => {
    const mounts = mountinfo([{ point: vol('storage', '..tmp') }])
    await expect(call([vol('storage')], guard(sees(vol('storage', '..tmp')), mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('D5 the own mount at volumes/storage/..tmp is probed at all', async () => {
    const asked: string[] = []
    const mounts = mountinfo([{ point: vol('storage', '..tmp') }])
    await call([vol('storage')], guard(all, mounts, asked))
    expect(asked).toContain(vol('storage', '..tmp'))
  })

  it('control: an own FILE mount at volumes/storage/x below a dir source is refused', async () => {
    const mounts = mountinfo([{ point: vol('storage', 'x') }])
    await expect(call([vol('storage')], guard(all, mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('D6 an own FILE mount at volumes/storage/..x below a dir source is refused', async () => {
    const mounts = mountinfo([{ point: vol('storage', '..x') }])
    await expect(call([vol('storage')], guard(all, mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('D7 a source DATA_PATH/..shared that is a link dangling in the panel is refused, not skipped', async () => {
    fs.symlinkSync(path.join(hostOnly, 'st'), path.join(data, '..shared'))
    fs.rmSync(path.join(hostOnly, 'st'), { recursive: true })
    await expect(call([vol('storage'), path.join(data, '..shared')], guard(all))).rejects.toBeInstanceOf(DataPathError)
  })

  it('D8 a source DATA_PATH/..shared the host does not see is probed and refused', async () => {
    fs.mkdirSync(path.join(data, '..shared'))
    const asked: string[] = []
    await expect(call([path.join(data, '..shared')], guard(sees(path.join(data, '..shared')), mountinfo(), asked))).rejects.toBeInstanceOf(DataPathError)
    expect(asked).toContain(path.join(data, '..shared'))
  })

  it('control: a sibling of DATA_PATH whose name only shares the prefix (`data..x`) stays outside and is not asked about', async () => {
    const sibling = `${data}..x`
    fs.mkdirSync(sibling)
    const asked: string[] = []
    await expect(call([sibling], guard(sees(sibling), mountinfo(), asked))).resolves.toBeUndefined()
    expect(asked).not.toContain(sibling)
  })

  it('control: a source really above DATA_PATH (`..` as a whole segment) stays outside', async () => {
    const asked: string[] = []
    await expect(call([root], guard(sees(root), mountinfo(), asked))).resolves.toBeUndefined()
    expect(asked).not.toContain(root)
  })
})
