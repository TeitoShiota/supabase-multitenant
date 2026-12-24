/**
 * Layer proof and symlinks. Class: a layer directory that is not really in our writable layer.
 *
 * A layer directory (/tmp, /var/tmp, /app, ...) proves identity only when the directory the nonce
 * really lands in lies outside every own mount. Cell table: how the directory resolves (plain, link
 * into a bind, link into DATA_PATH, link to a mount point itself, ancestor link, link out of the
 * layer into the layer, unresolvable, relative result, non-string result, swapped while the daemon
 * was asked) x what the proof is used for (a forged answer with a wrong bind below DATA_PATH).
 * The daemon is modelled by `seen`: the set of absolute paths the victim container can see.
 */
import { mkdtempSync, mkdirSync, rmSync, symlinkSync } from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const DATA = '/srv/smt'
const SHARED = '/srv/shared'
const root = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const ownEtc = ['hostname', 'hosts', 'resolv.conf'].map((f, i) => `${40 + i} 30 8:1 /opt/etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
const data = `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`
const shared = `53 30 8:1 ${SHARED} ${SHARED} rw - ext4 /dev/sda1 rw`
const wrong = `52 51 8:1 /srv/other ${DATA}/projects rw - ext4 /dev/sda1 rw`
const bind = (s: string, d: string) => ({ Type: 'bind', Source: s, Destination: d, RW: true })
// The answer is forged: it shows the correct binds only, while this process has a wrong bind below DATA.
const forged = { Id: SELF, Name: '/victim', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED)] } as InspectedContainer
const truthful = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED), bind('/srv/other', `${DATA}/projects`)] } as InspectedContainer
const alone = [{ Id: SELF, Names: ['/victim'], HostConfig: { NetworkMode: 'bridge' } }]

function deps(realpath: GuardDeps['realpath'], seen: (p: string) => boolean, answer: InspectedContainer = forged): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return [root, ...ownEtc, data, shared, wrong].join('\n') + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => SELF.slice(0, 12),
    inspect: async () => answer,
    listContainers: async () => alone,
    // The victim sees the DATA root and SHARED (shared binds) plus whatever `seen` adds. It never
    // sees a file we write below DATA/projects: that is our wrong bind, the victim has none.
    visibleToDaemon: async (_id: string, p: string) => p === DATA || p === SHARED || (p !== `${DATA}/projects` && !p.startsWith(`${DATA}/projects/`) && seen(p)),
    realpath,
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('layer proof: where the layer dir really resolves', () => {
  const cases: [string, (p: string) => string, (p: string) => boolean][] = [
    ['link into DATA_PATH', (p) => (p === '/tmp' ? `${DATA}/tmp` : p), (p) => p === `${DATA}/tmp`],
    ['link into a shared bind', (p) => (p === '/var/tmp' ? `${SHARED}/x` : p), (p) => p === `${SHARED}/x`],
    ['link to the mount point itself', (p) => (p === '/opt' ? DATA : p), (p) => p === DATA],
    ['link to the shared mount point', (p) => (p === '/app' ? SHARED : p), (p) => p === SHARED],
    ['an ancestor link: /var/tmp resolves below SHARED', (p) => (p === '/var/tmp' ? `${SHARED}/var/tmp` : p), (p) => p.startsWith(SHARED)],
    ['every layer dir links into DATA_PATH', (p) => `${DATA}${p}`, (p) => p.startsWith(DATA)],
  ]
  for (const [name, realpath, seen] of cases) {
    it(`${name}: no proof, the forged answer does not decide`, async () => {
      const r = await checkDataPath(deps(realpath, seen))
      expect(r.status).toBe('unverified')
    })
  }

  it('control: a real layer dir (nothing resolves into a mount) that the daemon sees is proof, the answer decides', async () => {
    // The answer lists no wrong bind and this process has one: with proof, the nested check must catch it.
    // With a valid layer proof the answer is about this container, so it tells the truth: the wrong bind shows.
    const r = await checkDataPath(deps((p) => p, (p) => p === '/tmp', truthful))
    expect(r.status).toBe('mismatch')
  })

  it('a link inside the layer (outside every mount) still counts as the layer', async () => {
    const r = await checkDataPath(deps((p) => (p === '/tmp' ? '/var/cache/real-tmp' : p), (p) => p === '/var/cache/real-tmp', truthful))
    expect(r.status).toBe('mismatch')
  })

  const bad: [string, GuardDeps['realpath']][] = [
    ['throws', () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) }],
    ['returns a relative path', () => 'tmp'],
    ['returns an empty string', () => ''],
    ['returns a non-string', () => 42 as unknown as string],
    ['returns undefined', () => undefined as unknown as string],
  ]
  for (const [name, realpath] of bad) {
    it(`unresolvable layer dir (${name}): no proof, no crash`, async () => {
      const r = await checkDataPath(deps(realpath, () => true))
      expect(r.status).toBe('unverified')
    })
  }

  it('a link swapped while the daemon was asked gives no proof', async () => {
    let calls = 0
    const realpath = (p: string) => (p === '/tmp' ? (++calls % 2 === 1 ? '/var/cache/real-tmp' : `${DATA}/tmp`) : `${DATA}${p}`)
    const r = await checkDataPath(deps(realpath, (p) => p === '/var/cache/real-tmp'))
    expect(r.status).toBe('unverified')
  })
})

describe('layer proof with the real realpathSync', () => {
  it('a symlink to a directory is resolved before it is compared with the mounts', async () => {
    const base = mkdtempSync(path.join(os.tmpdir(), 'smt-realpath-'))
    try {
      mkdirSync(path.join(base, 'bind'))
      mkdirSync(path.join(base, 'bind', 'tmp'))
      symlinkSync(path.join(base, 'bind', 'tmp'), path.join(base, 'tmp-link'))
      const { realpathSync } = await import('fs')
      const resolved = realpathSync(path.join(base, 'tmp-link'))
      expect(resolved).toBe(realpathSync(path.join(base, 'bind', 'tmp')))
      expect(resolved.startsWith(realpathSync(path.join(base, 'bind')))).toBe(true)
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  })
})
