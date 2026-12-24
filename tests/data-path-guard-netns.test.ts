import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'
import { mountinfoFor } from './helpers/mountinfo'

const ID = 'c'.repeat(64)
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

function deps(answer: InspectedContainer, mountinfo: string): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: '/srv/smt' },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return mountinfo
      throw new Error('ENOENT')
    },
    hostname: () => ID.slice(0, 12),
    listContainers: async () => [{ Id: ID, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }],
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
    inspect: async () => answer,
  }
}

afterEach(() => resetDataPathGuardCache())

describe('the daemon answer must agree with this process\'s own mounts', () => {
  const answer = { Mounts: [bind('/srv/smt', '/srv/smt')] }

  it('a mount here that the answer does not list is unverified, never ok', async () => {
    const own = mountinfoFor(ID, { Mounts: [bind('/srv/smt', '/srv/smt'), bind('/x', '/srv/smt/extra')] })
    expect((await checkDataPath(deps(answer, own))).status).toBe('unverified')
  })

  it('a mount the answer lists that this process does not have is unverified', async () => {
    const own = mountinfoFor(ID, { Mounts: [] })
    expect((await checkDataPath(deps(answer, own))).status).toBe('unverified')
  })

  it('an unreadable mount table is unverified: the answer cannot be checked', async () => {
    const d = deps(answer, mountinfoFor(ID, answer))
    d.readFile = (p) => {
      if (p === '/proc/self/mountinfo') return `4 2 8:1 /var/lib/docker/containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sda1 rw`
      throw new Error('ENOENT')
    }
    expect((await checkDataPath(d)).status).toBe('unverified')
  })

  it('a tmpfs on DATA_PATH itself is a mismatch', async () => {
    const a = { Mounts: [bind('/srv/smt', '/srv/smt')], HostConfig: { Tmpfs: { '/srv/smt': 'size=1m' } } }
    const r = await checkDataPath(deps(a, mountinfoFor(ID, a)))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv/smt')
  })

  it('a tmpfs above DATA_PATH with no more specific bind on it is a mismatch', async () => {
    // (a same-path bind ON DATA_PATH sits on top of an ancestor tmpfs and is fine: data-path-guard-r3)
    const a = { Mounts: [], HostConfig: { Tmpfs: { '/srv': 'size=1m' } } }
    const r = await checkDataPath(deps(a, mountinfoFor(ID, a)))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv')
  })

  it('a malformed Tmpfs value (array, string) is ignored, not a crash', async () => {
    for (const bad of [['/srv/smt'], 'x', 5]) {
      const a = { Mounts: [bind('/srv/smt', '/srv/smt')], HostConfig: { Tmpfs: bad } } as unknown as InspectedContainer
      expect((await checkDataPath(deps(a, mountinfoFor(ID, { Mounts: a.Mounts })))).status).toBe('ok')
    }
  })

  it('a path with a space (octal-escaped in mountinfo) still matches', async () => {
    const a = { Mounts: [bind('/srv/my data', '/srv/my data')] }
    const d = deps(a, mountinfoFor(ID, a))
    d.env.DATA_PATH = '/srv/my data'
    expect((await checkDataPath(d)).status).toBe('ok')
  })
})
