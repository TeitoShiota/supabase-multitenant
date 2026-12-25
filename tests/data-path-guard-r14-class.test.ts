// Round 14 class: no path counts as "does not exist yet" when a link on its lexical path cannot be
// followed to its end in the panel. The host follows the link text on its own filesystem and binds
// whatever it has there, so the panel's ENOENT proves nothing. One test per cell: place of the link
// (the source, an ancestor, a hop of a chain, the file chain, the startup dirs) x shape (absolute,
// relative, dangling on both sides, chain dangling at the end) plus controls that must stay ok.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { planBindChecks } from '../src/lib/compose-binds'
import { existingDir, unresolvableLink } from '../src/lib/data-path-guard'

let root: string
let data: string
let vols: string
const missing = () => path.join(root, 'nowhere')

const plan = (...sources: string[]) => planBindChecks(sources, [data], [])
const refused = (...sources: string[]) => plan(...sources).refusals.length > 0

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r14c-')))
  data = path.join(root, 'data')
  vols = path.join(data, 'projects', 'acme', 'docker', 'volumes')
  fs.mkdirSync(path.join(vols, 'db'), { recursive: true })
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r14 class: planBindChecks refuses a link that dangles in the panel', () => {
  it('dir source, absolute dangling link', () => {
    fs.symlinkSync(path.join(missing(), 'st'), path.join(vols, 'storage'))
    expect(refused(path.join(vols, 'storage'))).toBe(true)
  })
  it('dir source, relative dangling link', () => {
    fs.symlinkSync('../../../../../../nowhere/st', path.join(vols, 'storage'))
    expect(refused(path.join(vols, 'storage'))).toBe(true)
  })
  it('file source, absolute dangling link', () => {
    fs.symlinkSync(path.join(missing(), 'x.sql'), path.join(vols, 'db', 'a.sql'))
    expect(refused(path.join(vols, 'db', 'a.sql'))).toBe(true)
  })
  it('file source, relative dangling link', () => {
    fs.symlinkSync('../../nowhere/x.sql', path.join(vols, 'db', 'a.sql'))
    expect(refused(path.join(vols, 'db', 'a.sql'))).toBe(true)
  })
  it('ancestor of a missing source is a dangling link', () => {
    const dockerDir = path.dirname(vols)
    fs.rmSync(vols, { recursive: true })
    fs.symlinkSync(path.join(missing(), 'vols'), vols)
    expect(refused(path.join(dockerDir, 'volumes', 'storage'))).toBe(true)
  })
  it('ancestor of an existing-looking file path is a dangling link', () => {
    fs.rmSync(path.join(vols, 'db'), { recursive: true })
    fs.symlinkSync(path.join(missing(), 'db'), path.join(vols, 'db'))
    expect(refused(path.join(vols, 'db', 'a.sql'))).toBe(true)
  })
  it('chain whose second hop dangles (dir)', () => {
    fs.symlinkSync(path.join(missing(), 'st'), path.join(data, 'hop'))
    fs.symlinkSync(path.join(data, 'hop'), path.join(vols, 'storage'))
    expect(refused(path.join(vols, 'storage'))).toBe(true)
  })
  it('chain whose second hop dangles (file)', () => {
    fs.symlinkSync(path.join(missing(), 'x.sql'), path.join(data, 'hop'))
    fs.symlinkSync(path.join(data, 'hop'), path.join(vols, 'db', 'a.sql'))
    expect(refused(path.join(vols, 'db', 'a.sql'))).toBe(true)
  })
  it('dangling on both sides (the target is missing in the panel and on the host)', () => {
    fs.symlinkSync(path.join(data, 'gone'), path.join(vols, 'storage'))
    expect(refused(path.join(vols, 'storage'))).toBe(true)
  })
  it('a dangling link below a path that is probed does not hide behind a good source', () => {
    fs.symlinkSync(path.join(missing(), 'st'), path.join(vols, 'storage'))
    const p = plan(path.join(vols, 'db'), path.join(vols, 'storage'))
    expect(p.refusals).toHaveLength(1)
  })
})

describe('r14 class: controls stay ok', () => {
  it('a missing source below real directories is probed at its nearest existing ancestor', () => {
    const p = plan(path.join(vols, 'not-yet', 'deeper'))
    expect(p.refusals).toEqual([])
    expect(p.dirs.length).toBeGreaterThan(0)
  })
  it('a link that resolves (dir and file) is not refused', () => {
    fs.mkdirSync(path.join(data, 'real', 'st'), { recursive: true })
    fs.writeFileSync(path.join(data, 'real', 'x.sql'), 'select 1')
    fs.symlinkSync(path.join(data, 'real', 'st'), path.join(vols, 'storage'))
    fs.symlinkSync('../../../../../real/x.sql', path.join(vols, 'db', 'a.sql'))
    expect(plan(path.join(vols, 'storage'), path.join(vols, 'db', 'a.sql')).refusals).toEqual([])
  })
})

describe('r14 class: unresolvableLink and existingDir (also used for the startup dirs)', () => {
  it('names the first link that cannot be followed', () => {
    const link = path.join(data, 'projects')
    fs.rmSync(link, { recursive: true })
    fs.symlinkSync(path.join(missing(), 'p'), link)
    expect(unresolvableLink(path.join(link, 'acme', 'docker'))).toBe(link)
    expect(unresolvableLink(link)).toBe(link)
  })
  it('is null for plain paths, missing paths and links that resolve', () => {
    expect(unresolvableLink(vols)).toBeNull()
    expect(unresolvableLink(path.join(vols, 'nope', 'deeper'))).toBeNull()
    fs.symlinkSync(vols, path.join(root, 'ok'))
    expect(unresolvableLink(path.join(root, 'ok', 'db'))).toBeNull()
  })
  it('a symlink loop is unresolvable', () => {
    fs.symlinkSync(path.join(root, 'b'), path.join(root, 'a'))
    fs.symlinkSync(path.join(root, 'a'), path.join(root, 'b'))
    expect(unresolvableLink(path.join(root, 'a'))).toBe(path.join(root, 'a'))
  })
  it('existingDir: the dir itself, an ancestor of a missing one, null below a dangling link', () => {
    expect(existingDir(vols)).toBe(vols)
    expect(existingDir(path.join(vols, 'nope', 'x'))).toBe(vols)
    const projects = path.join(data, 'projects')
    fs.rmSync(projects, { recursive: true })
    fs.symlinkSync(path.join(missing(), 'p'), projects)
    expect(existingDir(projects)).toBeNull()
    expect(existingDir(path.join(projects, 'acme'))).toBeNull()
  })
  it('existingDir: a link to an existing directory resolves like the panel does', () => {
    fs.symlinkSync(vols, path.join(root, 'ok'))
    expect(existingDir(path.join(root, 'ok'))).toBe(path.join(root, 'ok'))
  })
})
