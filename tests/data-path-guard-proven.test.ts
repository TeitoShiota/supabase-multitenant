/**
 * The per-bind source comparison only decides when the container's identity is NOT proven otherwise.
 * Proven = the own 64-hex id from Docker's containers/<id>/ files, the container is in the daemon's
 * list, and no container joins its network namespace (or the writable layer matches).
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const DATA = '/srv/smt'
const root = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const etc = (id: string) =>
  ['hostname', 'hosts', 'resolv.conf']
    .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
    .join('\n')
const ownEtc = ['hostname', 'hosts', 'resolv.conf']
  .map((f, i) => `${40 + i} 30 8:1 /opt/etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
  .join('\n')
const data = `51 30 8:1 /data/real/smt ${DATA} rw - ext4 /dev/sda1 rw`
const answer = { Id: SELF, Name: '/panel', Mounts: [{ Type: 'bind', Source: DATA, Destination: DATA, RW: true }] } as InspectedContainer

function deps(mountinfo: string, list: unknown, hostname = SELF.slice(0, 12)): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => hostname,
    inspect: async () => answer,
    listContainers: async () => list as never,
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('identity proven: the source comparison does not decide', () => {
  const alone = [{ Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]

  it('symlinked DATA_PATH, id from Docker files, in the list, no sharer: ok', async () => {
    expect((await checkDataPath(deps([root, etc(SELF), data].join('\n'), alone))).status).toBe('ok')
  })

  it('the panel itself is missing from the list: not proven, source check applies', async () => {
    expect((await checkDataPath(deps([root, etc(SELF), data].join('\n'), []))).status).toBe('unverified')
  })

  it('the list has other containers but not the panel: not proven', async () => {
    const other = [{ Id: 'c'.repeat(64), Names: ['/x'], HostConfig: { NetworkMode: 'bridge' } }]
    expect((await checkDataPath(deps([root, etc(SELF), data].join('\n'), other))).status).toBe('unverified')
  })

  it('id from the hostname fallback and no nonce proof: a symlinked DATA_PATH stays unverified', async () => {
    const d = deps([root, ownEtc, data].join('\n'), alone)
    d.visibleToDaemon = async () => false
    expect((await checkDataPath(d)).status).toBe('unverified')
  })

  it('a sharer still wins over everything', async () => {
    const list = [...alone, { Id: 'd'.repeat(64), Names: ['/vpn'], HostConfig: { NetworkMode: `container:${SELF}` } }]
    expect((await checkDataPath(deps([root, etc(SELF), data].join('\n'), list))).status).toBe('unverified')
  })
})
