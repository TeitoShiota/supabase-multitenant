// Reviewer acceptance, round 15 (card A). Class: `docker compose config` reports bind sources by the
// PANEL's PHYSICAL path (compose resolves `./x` against getcwd(), and the panel's PWD=/app gives it no
// lexical name), while assertComposeBinds scopes sources by LEXICAL roots (DATA_PATH, DATA_PATH/projects,
// the compose dir) and skips every source "outside" them as the operator's host path. In a correct
// deployment where a component below DATA_PATH is a symlink (`projects -> /mnt/big/projects`, or a slug
// dir), every bind source is skipped and the r11-r14 refusals all reopen.
// Live: ~/.cache/smt-tmp/rev-a/r15/live-r15.log (X1 dir link and X2 file link to host-only data, X3 tmpfs,
// X4 wrong bind: GUARD ok each time; X5 control without the projects link: refused).
//
// The config stubs return what compose really prints in that layout: physical paths. Do not change them
// to lexical paths; the lexical control at the end covers that form.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let big: string
let hostOnly: string
let outside: string
/** The compose dir as the panel names it (lexical, through the symlink). */
let dockerDir: string
/** The same dir as compose reports it (physical). */
let physDir: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

function mountinfo(extra: Array<{ point: string; root?: string; fstype?: string }> = []): string {
  return (
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
      `3 1 8:1 ${data} ${data} rw,relatime - ext4 /dev/sda1 rw`,
      `4 1 8:2 ${big} ${big} rw,relatime - ext4 /dev/sdb1 rw`,
      ...extra.map((m, i) => `${10 + i} 4 8:3 ${m.root ?? '/'} ${m.point} rw,relatime - ${m.fstype ?? 'ext4'} /dev/sdc1 rw`),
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
/** The host does not see `hidden` (by either name: physical, or lexical through the projects link). */
const sees = (hidden: string[]) => (dir: string): HostSees => {
  const names = hidden.flatMap((h) => [h, h.replace(physDir, dockerDir)])
  return names.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes'
}
const all = (): HostSees => 'yes'
const phys = (...p: string[]) => path.join(physDir, 'volumes', ...p)
const call = (sources: string[], g: GuardDeps, dir = dockerDir) =>
  assertComposeBinds(dir, ENV, { run: async () => config(sources), guard: g, warn: quiet })

/** data/projects -> big/projects; the project lives on the "big" disk, mounted same-path. */
beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r15-')))
  data = path.join(root, 'data')
  big = path.join(root, 'big')
  hostOnly = path.join(root, 'hostonly')
  outside = path.join(root, 'outside')
  physDir = path.join(big, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(physDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(physDir, 'volumes', 'storage', 'stub'), { recursive: true })
  fs.writeFileSync(path.join(physDir, 'volumes', 'db', '98-webhooks.sql'), 'select 1')
  fs.mkdirSync(data, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.symlinkSync(path.join(big, 'projects'), path.join(data, 'projects'))
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r15: bind sources compose reports by their physical path below a symlinked projects dir', () => {
  it('control: a correct project in this layout has its bind sources probed, not skipped', async () => {
    const asked: string[] = []
    await expect(call([phys('db', '98-webhooks.sql'), phys('storage')], guard(all, mountinfo(), asked))).resolves.toBeUndefined()
    expect(asked.some((d) => d.endsWith('/volumes/storage'))).toBe(true)
    expect(asked.some((d) => d.endsWith('/volumes/db'))).toBe(true)
  })

  it('X1 dir source volumes/storage is a link that dangles in the panel (host-only data on the host): refused', async () => {
    fs.rmSync(phys('storage'), { recursive: true })
    fs.symlinkSync(path.join(hostOnly, 'st'), phys('storage'))
    await expect(call([phys('db', '98-webhooks.sql'), phys('storage')], guard(all))).rejects.toBeInstanceOf(DataPathError)
  })

  it('X2 file source 98-webhooks.sql is a link that dangles in the panel: refused', async () => {
    fs.rmSync(phys('db', '98-webhooks.sql'))
    fs.symlinkSync(path.join(hostOnly, 'x.sql'), phys('db', '98-webhooks.sql'))
    await expect(call([phys('db', '98-webhooks.sql'), phys('storage')], guard(all))).rejects.toBeInstanceOf(DataPathError)
  })

  it('X3 the panel has a tmpfs at volumes/storage the host does not see: refused', async () => {
    const mounts = mountinfo([{ point: phys('storage'), fstype: 'tmpfs' }])
    await expect(call([phys('db', '98-webhooks.sql'), phys('storage')], guard(sees([phys('storage')]), mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('X4 the panel has a different bind at volumes (the host sees another dir there): refused', async () => {
    const mounts = mountinfo([{ point: path.join(physDir, 'volumes'), root: '/wrong' }])
    await expect(call([phys('db', '98-webhooks.sql'), phys('storage')], guard(sees([path.join(physDir, 'volumes')]), mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('S1 a panel mount below the storage source the host does not see: refused', async () => {
    const mounts = mountinfo([{ point: phys('storage', 'stub'), fstype: 'tmpfs' }])
    await expect(call([phys('storage')], guard(sees([phys('storage', 'stub')]), mounts))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a symlinked SLUG dir (projects/acme -> big/acme) is covered the same way: X1 refused', async () => {
    const slugReal = path.join(big, 'acme-real', 'docker')
    fs.mkdirSync(path.join(slugReal, 'volumes'), { recursive: true })
    fs.symlinkSync(path.join(hostOnly, 'st'), path.join(slugReal, 'volumes', 'storage'))
    fs.symlinkSync(path.join(big, 'acme-real'), path.join(big, 'projects', 'beta'))
    const lexical = path.join(data, 'projects', 'beta', 'docker')
    await expect(call([path.join(slugReal, 'volumes', 'storage')], guard(all), lexical)).rejects.toBeInstanceOf(DataPathError)
  })
})

describe('r15 controls that must keep passing', () => {
  it('a source outside every data dir and outside where they resolve (an operator host path) is still not asked about', async () => {
    const asked: string[] = []
    await expect(call([path.join(outside, 'docker.sock')], guard(all, mountinfo(), asked))).resolves.toBeUndefined()
    expect(asked).toEqual([])
  })

  it('the same sources given lexically (compose run with a lexical PWD) are still refused for X1', async () => {
    fs.rmSync(phys('storage'), { recursive: true })
    fs.symlinkSync(path.join(hostOnly, 'st'), phys('storage'))
    await expect(call([path.join(dockerDir, 'volumes', 'storage')], guard(all))).rejects.toBeInstanceOf(DataPathError)
  })
})
