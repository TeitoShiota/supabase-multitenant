/**
 * Reviewer acceptance, round 6: the per-bind source check (data-path-guard.ts:335-346) blocks
 * CORRECT same-path panels whose host data directory is not a plain directory at its own path.
 *
 * mountinfo field 4 is the path inside the source filesystem AFTER the kernel resolved it, while
 * the daemon's `Source` is the path the operator wrote. They differ, and the guard calls the
 * container "a different container", for two very common layouts:
 *  - DATA_PATH is a host symlink to a bigger disk (`/etc/supabase-multitenant -> /mnt/disk/smt`);
 *  - DATA_PATH is itself a host bind mount (fstab `/mnt/data/volumes/panel /srv/smt none bind`).
 * Docker resolves the symlink / follows the bind on the host, the panel writes through the same
 * directory, and compose on the host resolves the same path: nothing is wrong, yet every compose
 * call is refused with a message about `network_mode: container:<x>`, which the operator never used.
 * Reproduced live (Docker 29.10.2, containerd snapshotter): ~/.cache/smt-tmp/rev-a/r6/
 * live-r6-symlink.log (S1, S2, S3 unverified; S0 control ok) and live-r6-hostbind.log (H1, H2).
 *
 * Since rounds 4-5, identity no longer needs the bind sources when it is proven otherwise: the own
 * 64-hex id from Docker's containers/<id>/ files plus a container list with no namespace sharer, or
 * an equal writable layer. The controls pin what must stay refused.
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const SIDECAR = 'b'.repeat(64)
const DATA = '/srv/smt'

const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const rootUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/w'
const dockerEtc = (id: string) =>
  ['hostname', 'hosts', 'resolv.conf']
    .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
    .join('\n')
const ownEtc = ['hostname', 'hosts', 'resolv.conf']
  .map((f, i) => `${40 + i} 30 8:1 /opt/panel-etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
  .join('\n')
const dataLine = (root: string, dev = '8:1', fsdev = '/dev/sda1') => `51 30 ${dev} ${root} ${DATA} rw - ext4 ${fsdev} rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

type Listed = { Id: string; Names?: string[]; HostConfig?: { NetworkMode?: string } }
const alone: Listed[] = [{ Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]

function deps(mountinfo: string, answer: InspectedContainer, list: Listed[] = alone, hostname = SELF.slice(0, 12)): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => hostname,
    inspect: async () => answer,
    listContainers: async () => list,
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
  } as unknown as GuardDeps
}

const answerFor = (source: string, extra: Partial<InspectedContainer> = {}): InspectedContainer =>
  ({ Id: SELF, Name: '/panel', Mounts: [bind(source, DATA)], ...extra }) as InspectedContainer

afterEach(() => resetDataPathGuardCache())

describe('R6: a correct same-path panel whose host data dir is a symlink or a host bind', () => {
  it('DATA_PATH is a host symlink to a dir on the same filesystem (live S1): ok', async () => {
    // Docker records Source as written (/srv/smt); the kernel shows the resolved dir.
    const mi = [rootNoUpper, dockerEtc(SELF), dataLine('/data/real/smt')].join('\n')
    expect((await checkDataPath(deps(mi, answerFor(DATA)))).status).toBe('ok')
  })

  it('DATA_PATH is a host symlink to a dir on another disk (live S3): ok', async () => {
    const mi = [rootNoUpper, dockerEtc(SELF), dataLine('/panel-data', '8:17', '/dev/sdb1')].join('\n')
    expect((await checkDataPath(deps(mi, answerFor(DATA)))).status).toBe('ok')
  })

  it('DATA_PATH is an fstab bind of <disk>/volumes/panel (live H1): ok', async () => {
    const mi = [rootNoUpper, dockerEtc(SELF), dataLine('/volumes/panel', '8:17', '/dev/sdb1')].join('\n')
    expect((await checkDataPath(deps(mi, answerFor(DATA)))).status).toBe('ok')
  })

  it('with a writable-layer proof, a symlinked DATA_PATH is ok too', async () => {
    const mi = [rootUpper, dockerEtc(SELF), dataLine('/data/real/smt')].join('\n')
    const answer = answerFor(DATA, { GraphDriver: { Data: { UpperDir: '/var/lib/docker/overlay2/x/diff' } } } as Partial<InspectedContainer>)
    expect((await checkDataPath(deps(mi, answer))).status).toBe('ok')
  })
})

describe('R6 controls: what must stay refused', () => {
  it('a symlinked DATA_PATH in a shared network namespace is still unverified', async () => {
    const mi = [rootNoUpper, dockerEtc(SIDECAR), dataLine('/data/real/smt')].join('\n')
    const list: Listed[] = [
      { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
      { Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: `container:${SIDECAR}` } },
    ]
    const answer = { Id: SIDECAR, Name: '/vpn', Mounts: [bind(DATA, DATA)] } as InspectedContainer
    expect((await checkDataPath(deps(mi, answer, list, SIDECAR.slice(0, 12)))).status).toBe('unverified')
  })

  it('a wrong panel in its own namespace (bind from another dir) is still a mismatch naming both paths', async () => {
    const mi = [rootNoUpper, dockerEtc(SELF), dataLine('/srv/other')].join('\n')
    const r = await checkDataPath(deps(mi, answerFor('/srv/other')))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/srv/other')
    expect(r.message).toContain(DATA)
  })

  it('with the id from the hostname fallback (own /etc binds) and no nonce proof, a source disagreement is never ok', async () => {
    // The hostname is the only identity there; a custom hex hostname can name another container.
    const mi = [rootNoUpper, ownEtc, dataLine('/srv/other')].join('\n')
    const d = deps(mi, answerFor(DATA))
    d.visibleToDaemon = async () => false
    expect((await checkDataPath(d)).status).not.toBe('ok')
  })
})
