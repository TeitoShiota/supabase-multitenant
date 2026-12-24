/**
 * Reviewer acceptance tests, round 3 of the DATA_PATH guard review.
 *
 * Each case was reproduced live with the built standalone server (see the review comment):
 *
 * N3: a WRONG panel (DATA_PATH bound from another host dir) inside the network namespace of a
 *     sidecar that mounts DATA_PATH same-path. /etc/hostname is the sidecar's, so the guard inspects
 *     the sidecar. The mount POINTS in the panel's own mountinfo and in the sidecar's `Mounts` agree,
 *     so the round-2 cross-check passes and the verdict is `ok`, while every file the panel writes
 *     lands in the other dir. The cross-check compares only mount points, never sources.
 * S:  a CORRECT same-path panel on a host that has its own filesystem mounted below DATA_PATH (a
 *     backup disk at DATA_PATH/backups, a dataset per project). Docker binds are recursive by default,
 *     so the submount shows up in the panel's mountinfo but not in `Mounts`. The guard says
 *     `unverified` ("network_mode: container:<x>") and blocks every compose call, although the host
 *     sees every path the panel sees.
 * A:  a tmpfs on an ANCESTOR of DATA_PATH with a same-path bind on DATA_PATH itself (read-only
 *     containers with `tmpfs: /srv` or `/run`). The bind sits on top of the tmpfs, so DATA_PATH is the
 *     host dir, yet the guard calls it a mismatch and the panel exits 1.
 *
 * If the fix adds a new injected dependency (e.g. listing containers), extend `deps()` here with a
 * truthful stub for each scenario; keep the assertions.
 */
import { describe, expect, it } from 'vitest'

import { checkDataPath, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = 'a'.repeat(64)
const SIDECAR = 'b'.repeat(64)
const DATA = '/srv/smt'

const etcFrom = (id: string) =>
  ['hostname', 'hosts', 'resolv.conf']
    .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw,relatime - ext4 /dev/sda1 rw`)
    .join('\n')

const ROOT = '30 20 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w'
const SOCK = '50 30 0:24 /docker.sock /var/run/docker.sock rw,nosuid - tmpfs tmpfs rw'
const dataBind = (mountPoint: string, root = mountPoint) => `51 30 8:1 ${root} ${mountPoint} rw,relatime - ext4 /dev/sda1 rw`

function deps(mountinfo: string, byId: Record<string, InspectedContainer>, hostname: string): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error(`ENOENT ${p}`)
    },
    hostname: () => hostname,
    listContainers: async () => [],
    inspect: async (id) => {
      const c = byId[id]
      if (!c) throw new Error(`Docker API answered 404 for container ${id.slice(0, 12)}`)
      return c
    },
  }
}

const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })
const sockMount = bind('/var/run/docker.sock', '/var/run/docker.sock')

describe('R3-N: wrong panel in a sidecar netns whose mount points match the sidecar', () => {
  it('is never ok when the bind at DATA_PATH comes from another host dir', async () => {
    // Own table: DATA_PATH bound from /srv/other (field 4). /etc/* and the hostname are the sidecar's.
    const mountinfo = [ROOT, etcFrom(SIDECAR), SOCK, dataBind(DATA, '/srv/other')].join('\n')
    const d = deps(
      mountinfo,
      {
        [SIDECAR]: { Mounts: [bind(DATA, DATA)], HostConfig: { NetworkMode: 'bridge' } } as unknown as InspectedContainer,
        [SELF]: {
          Mounts: [bind('/srv/other', DATA), sockMount],
          HostConfig: { NetworkMode: `container:${SIDECAR}` },
        } as unknown as InspectedContainer,
      },
      SIDECAR.slice(0, 12)
    )
    const r = await checkDataPath(d)
    expect(r.status).not.toBe('ok')
  })

  it('is never ok when the sidecar lists exactly the panel\'s mount points (socket included)', async () => {
    const mountinfo = [ROOT, etcFrom(SIDECAR), SOCK, dataBind(DATA, '/srv/other')].join('\n')
    const d = deps(
      mountinfo,
      { [SIDECAR]: { Mounts: [bind(DATA, DATA), sockMount] } as InspectedContainer },
      SIDECAR.slice(0, 12)
    )
    expect((await checkDataPath(d)).status).not.toBe('ok')
  })
})

describe('R3-S: host submount below a same-path bind (recursive bind, e.g. a backup disk)', () => {
  it('is ok, not unverified, when the host has its own filesystem at DATA_PATH/backups', async () => {
    const sub = `52 51 0:77 / ${DATA}/backups rw,relatime - ext4 /dev/sdb1 rw`
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, dataBind(DATA), sub].join('\n')
    const container = { Mounts: [bind(DATA, DATA), sockMount], HostConfig: { Tmpfs: null } } as unknown as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r).toMatchObject({ status: 'ok' })
  })

  it('is ok with one host dataset per project below DATA_PATH/projects', async () => {
    const subs = ['alpha', 'beta'].map((p, i) => `${60 + i} 51 0:${80 + i} / ${DATA}/projects/${p} rw - zfs pool/${p} rw`)
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, dataBind(DATA), ...subs].join('\n')
    const container = { Mounts: [bind(DATA, DATA), sockMount] } as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r).toMatchObject({ status: 'ok' })
  })
})

describe('R3-A: tmpfs on an ancestor of DATA_PATH, same-path bind on DATA_PATH itself', () => {
  it('is ok: the bind covers DATA_PATH, the tmpfs only holds the parent', async () => {
    const tmpfsLine = `49 30 0:60 / /srv rw,nosuid,nodev - tmpfs tmpfs rw`
    const bindOnTop = `51 49 8:1 ${DATA} ${DATA} rw,relatime - ext4 /dev/sda1 rw`
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, tmpfsLine, bindOnTop].join('\n')
    const container = {
      Mounts: [bind(DATA, DATA), sockMount],
      HostConfig: { Tmpfs: { '/srv': '' } },
    } as unknown as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r).toMatchObject({ status: 'ok' })
  })

  it('control: a tmpfs on the ancestor with NO bind on DATA_PATH is still not ok', async () => {
    const tmpfsLine = `49 30 0:60 / /srv rw,nosuid,nodev - tmpfs tmpfs rw`
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, tmpfsLine].join('\n')
    const container = { Mounts: [sockMount], HostConfig: { Tmpfs: { '/srv': '' } } } as unknown as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r.status).toBe('mismatch')
  })
})
