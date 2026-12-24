/**
 * The daemon's answer must be about THIS container, not a neighbour that shares /etc/hostname
 * (`network_mode: container:<x>`). Mount points agreeing is not proof: compare the writable layer
 * and the source side of each bind, and let host submounts ride along in a recursive bind.
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = 'a'.repeat(64)
const SIDECAR = 'b'.repeat(64)
const DATA = '/srv/smt'

const rootLine = (upper: string) =>
  `30 20 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=${upper},workdir=/w`
const etc = (id: string) =>
  ['hostname', 'hosts', 'resolv.conf']
    .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
    .join('\n')
const bindLine = (root: string, point: string, id = 51, parent = 30) => `${id} ${parent} 8:1 ${root} ${point} rw - ext4 /dev/sda1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

function deps(mountinfo: string, answer: InspectedContainer): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => SELF.slice(0, 12),
    listContainers: async () => [{ Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }],
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
    inspect: async () => answer,
  }
}

const withUpper = (upper: string, extra: Partial<InspectedContainer> = {}): InspectedContainer => ({
  GraphDriver: { Data: { UpperDir: upper } },
  Mounts: [bind(DATA, DATA)],
  ...extra,
})

afterEach(() => resetDataPathGuardCache())

describe('identity: writable layer', () => {
  it('the same upperdir is this container', async () => {
    const mi = [rootLine('/var/lib/docker/overlay2/x/diff'), etc(SELF), bindLine(DATA, DATA)].join('\n')
    expect((await checkDataPath(deps(mi, withUpper('/var/lib/docker/overlay2/x/diff')))).status).toBe('ok')
  })

  it('another upperdir is another container: unverified, even when every mount point agrees', async () => {
    const mi = [rootLine('/var/lib/docker/overlay2/mine/diff'), etc(SIDECAR), bindLine('/', DATA)].join('\n')
    const r = await checkDataPath(deps(mi, withUpper('/var/lib/docker/overlay2/sidecar/diff')))
    expect(r.status).toBe('unverified')
    expect(r.message).toContain('not the container this process runs in')
  })

  it('no upperdir on either side (another storage driver) falls back to the bind sources', async () => {
    const mi = ['30 20 0:50 / / rw - overlay overlay rw', etc(SELF), bindLine(DATA, DATA)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('ok')
  })
})

describe('identity: bind sources', () => {
  const upper = '/var/lib/docker/overlay2/x/diff'
  const root = rootLine(upper)

  it('a bind from another directory of the same filesystem is not ours', async () => {
    const mi = [root, etc(SIDECAR), bindLine('/srv/other', DATA)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('unverified')
  })

  it('a sibling that only shares a string prefix is not ours', async () => {
    const mi = [root, etc(SIDECAR), bindLine('/srv/smt2', DATA)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('unverified')
  })

  it('a bind from a disk mounted at /srv (field 4 is relative to that disk) is ours', async () => {
    const mi = [root, etc(SELF), bindLine('/smt', DATA)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('ok')
  })

  it('a btrfs subvolume root (/@/srv/smt) is ours', async () => {
    const mi = [root, etc(SELF), bindLine('/@/srv/smt', DATA)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('ok')
  })
})

describe('host submounts below a same-path bind', () => {
  const root = rootLine('/var/lib/docker/overlay2/x/diff')

  it('a submount two levels below the bind rides along', async () => {
    const mi = [
      root,
      etc(SELF),
      bindLine(DATA, DATA, 51),
      bindLine('/', `${DATA}/projects`, 52, 51),
      bindLine('/', `${DATA}/projects/alpha`, 53, 52),
    ].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('ok')
  })

  it('a mount below DATA_PATH whose parent chain does NOT lead to the bind is still unexplained', async () => {
    const mi = [root, etc(SELF), bindLine(DATA, DATA, 51), bindLine('/x', `${DATA}/stray`, 52, 30)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('unverified')
  })

  it('a loop in the parent chain does not hang', async () => {
    const mi = [root, etc(SELF), bindLine(DATA, DATA, 51), bindLine('/', `${DATA}/a`, 60, 61), bindLine('/', `${DATA}/b`, 61, 60)].join('\n')
    expect((await checkDataPath(deps(mi, { Mounts: [bind(DATA, DATA)] }))).status).toBe('unverified')
  })

  it('a host submount does not hide a nested bind from another source', async () => {
    const mi = [root, etc(SELF), bindLine(DATA, DATA, 51), bindLine('/', `${DATA}/backups`, 52, 51)].join('\n')
    const a = { Mounts: [bind(DATA, DATA), bind('/elsewhere', `${DATA}/backups`)] }
    // listed there, present here: the nested bind comes from elsewhere on the host -> mismatch
    expect((await checkDataPath(deps(mi, a))).status).toBe('mismatch')
  })
})

describe('tmpfs on an ancestor', () => {
  const root = rootLine('/var/lib/docker/overlay2/x/diff')

  it('a tmpfs on a DESCENDANT of DATA_PATH is still a mismatch even with the same-path bind', async () => {
    const mi = [root, etc(SELF), bindLine(DATA, DATA, 51), `52 51 0:60 / ${DATA}/projects rw - tmpfs tmpfs rw`].join('\n')
    const a = { Mounts: [bind(DATA, DATA)], HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } } }
    const r = await checkDataPath(deps(mi, a))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(`${DATA}/projects`)
  })

  it('a tmpfs on DATA_PATH with a bind on a PARENT of it is a mismatch', async () => {
    const mi = [root, etc(SELF), bindLine('/srv', '/srv', 51), `52 51 0:60 / ${DATA} rw - tmpfs tmpfs rw`].join('\n')
    const a = { Mounts: [bind('/srv', '/srv')], HostConfig: { Tmpfs: { [DATA]: '' } } }
    expect((await checkDataPath(deps(mi, a))).status).toBe('mismatch')
  })
})
