// Round 15 class sweep (card A). Class: the scope check names a root lexically while compose reports
// bind sources by the panel's PHYSICAL path (the panel's PWD is /app, so compose has no lexical name for
// the working directory). Every place a symlink can sit between the lexical DATA_PATH and the compose
// dir (DATA_PATH itself, projects, the slug dir, the docker dir) x every source kind and panel view
// (control, dangling dir link, dangling file link, tmpfs, wrong bind, mount below a source), with the
// config stub returning physical paths as compose prints them. Plus the `..` cell of fileChainDirs.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds, withResolvedForms } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

let root: string
let data: string
let big: string
let hostOnly: string
let dockerDir: string
let physDir: string

type Layout = 'projects' | 'slug' | 'docker' | 'data' | 'none'

/** Builds the project so that the lexical compose dir resolves, through one symlink, to physDir. */
function build(layout: Layout): void {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r15c-')))
  data = path.join(root, 'data')
  big = path.join(root, 'big')
  hostOnly = path.join(root, 'hostonly')
  fs.mkdirSync(hostOnly, { recursive: true })
  switch (layout) {
    case 'projects':
      physDir = path.join(big, 'projects', 'acme', 'docker')
      fs.mkdirSync(physDir, { recursive: true })
      fs.mkdirSync(data, { recursive: true })
      fs.symlinkSync(path.join(big, 'projects'), path.join(data, 'projects'))
      break
    case 'slug':
      physDir = path.join(big, 'acme', 'docker')
      fs.mkdirSync(physDir, { recursive: true })
      fs.mkdirSync(path.join(data, 'projects'), { recursive: true })
      fs.symlinkSync(path.join(big, 'acme'), path.join(data, 'projects', 'acme'))
      break
    case 'docker':
      physDir = path.join(big, 'acme-docker')
      fs.mkdirSync(physDir, { recursive: true })
      fs.mkdirSync(path.join(data, 'projects', 'acme'), { recursive: true })
      fs.symlinkSync(physDir, path.join(data, 'projects', 'acme', 'docker'))
      break
    case 'data':
      physDir = path.join(big, 'data', 'projects', 'acme', 'docker')
      fs.mkdirSync(physDir, { recursive: true })
      fs.symlinkSync(path.join(big, 'data'), data)
      break
    case 'none':
      physDir = path.join(data, 'projects', 'acme', 'docker')
      fs.mkdirSync(physDir, { recursive: true })
      break
  }
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(physDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(physDir, 'volumes', 'storage', 'stub'), { recursive: true })
  fs.writeFileSync(path.join(physDir, 'volumes', 'db', '98-webhooks.sql'), 'select 1')
}

function mountinfo(extra: Array<{ point: string; root?: string; fstype?: string }> = []): string {
  return (
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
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
/** The host does not see `hidden`, under either of its names (physical, or lexical through the link). */
const sees = (hidden: string[]) => (dir: string): HostSees => {
  const names = hidden.flatMap((h) => [h, h.replace(physDir, dockerDir)])
  return names.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes'
}
const all = (): HostSees => 'yes'
const phys = (...p: string[]) => path.join(physDir, 'volumes', ...p)
const call = (sources: string[], g: GuardDeps) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => config(sources), guard: g, warn: quiet })

afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

for (const layout of ['projects', 'slug', 'docker', 'data', 'none'] as const) {
  describe(`r15 class: symlink at ${layout} (physical sources, lexical roots)`, () => {
    beforeEach(() => build(layout))
    const both = () => [phys('db', '98-webhooks.sql'), phys('storage')]

    it('control: a correct project has its bind sources probed', async () => {
      const asked: string[] = []
      await expect(call(both(), guard(all, mountinfo(), asked))).resolves.toBeUndefined()
      expect(asked.some((d) => d.endsWith('/volumes/storage'))).toBe(true)
      expect(asked.some((d) => d.endsWith('/volumes/db'))).toBe(true)
    })

    it('a dir source that is a link dangling in the panel: refused', async () => {
      fs.rmSync(phys('storage'), { recursive: true })
      fs.symlinkSync(path.join(hostOnly, 'st'), phys('storage'))
      await expect(call(both(), guard(all))).rejects.toBeInstanceOf(DataPathError)
    })

    it('a file source that is a link dangling in the panel: refused', async () => {
      fs.rmSync(phys('db', '98-webhooks.sql'))
      fs.symlinkSync(path.join(hostOnly, 'x.sql'), phys('db', '98-webhooks.sql'))
      await expect(call(both(), guard(all))).rejects.toBeInstanceOf(DataPathError)
    })

    it('a tmpfs the panel has at volumes/storage: refused', async () => {
      const mounts = mountinfo([{ point: phys('storage'), fstype: 'tmpfs' }])
      await expect(call(both(), guard(sees([phys('storage')]), mounts))).rejects.toBeInstanceOf(DataPathError)
    })

    it('a different bind at volumes: refused', async () => {
      const mounts = mountinfo([{ point: path.join(physDir, 'volumes'), root: '/wrong' }])
      await expect(call(both(), guard(sees([path.join(physDir, 'volumes')]), mounts))).rejects.toBeInstanceOf(DataPathError)
    })

    it('a tmpfs below the storage source: refused', async () => {
      const mounts = mountinfo([{ point: phys('storage', 'stub'), fstype: 'tmpfs' }])
      await expect(call([phys('storage')], guard(sees([phys('storage', 'stub')]), mounts))).rejects.toBeInstanceOf(DataPathError)
    })

    it('the host not seeing the compose dir at all: refused', async () => {
      await expect(call(both(), guard(sees([physDir])))).rejects.toBeInstanceOf(DataPathError)
    })

    it('a source outside every root (operator host path) is still skipped', async () => {
      const outside = path.join(root, 'outside')
      fs.mkdirSync(outside)
      const asked: string[] = []
      await expect(call([outside], guard(all, mountinfo(), asked))).resolves.toBeUndefined()
      expect(asked.some((d) => d.startsWith(outside))).toBe(false)
    })

    it('the same sources reported by their LEXICAL path are refused the same way', async () => {
      fs.rmSync(phys('storage'), { recursive: true })
      fs.symlinkSync(path.join(hostOnly, 'st'), phys('storage'))
      await expect(call([path.join(dockerDir, 'volumes', 'storage')], guard(all))).rejects.toBeInstanceOf(DataPathError)
    })
  })
}

describe('r15 class: withResolvedForms', () => {
  beforeEach(() => build('projects'))
  it('adds the realpath of a root that resolves and keeps the lexical name', () => {
    const forms = withResolvedForms([path.join(data, 'projects'), dockerDir])
    expect(forms).toContain(path.join(data, 'projects'))
    expect(forms).toContain(path.join(big, 'projects'))
    expect(forms).toContain(physDir)
  })
  it('keeps a root that does not resolve as it is, without throwing', () => {
    expect(withResolvedForms([path.join(root, 'nope')])).toEqual([path.join(root, 'nope')])
  })
})

describe('r15 class: a leading `..` in the link text of a file source (lexical vs physical parent)', () => {
  const link = () => {
    fs.writeFileSync(phys('shared.sql'), 'select 1')
    fs.rmSync(phys('db', '98-webhooks.sql'))
    fs.symlinkSync('../shared.sql', phys('db', '98-webhooks.sql'))
  }
  it('control, no symlink on the way: the chain is probed and passes', async () => {
    build('none')
    link()
    await expect(call([phys('db', '98-webhooks.sql')], guard(all))).resolves.toBeUndefined()
  })
  it('a source named lexically through a symlinked projects dir: refused (parents differ by name)', async () => {
    build('projects')
    link()
    const lexicalSource = path.join(dockerDir, 'volumes', 'db', '98-webhooks.sql')
    await expect(call([lexicalSource], guard(all))).rejects.toBeInstanceOf(DataPathError)
  })
  it('a source named by its physical path in the same layout: probed, passes', async () => {
    build('projects')
    link()
    await expect(call([phys('db', '98-webhooks.sql')], guard(all))).resolves.toBeUndefined()
  })
})
