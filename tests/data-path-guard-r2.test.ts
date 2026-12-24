/**
 * Reviewer acceptance tests, round 2 of the DATA_PATH guard review.
 *
 * Both cases were reproduced live with the built standalone server (see the review comment):
 *
 * N: a panel that shares another container's network namespace (`network_mode: container:<x>`, e.g.
 *    a VPN or tailscale sidecar) gets that container's /etc/hostname, /etc/hosts and
 *    /etc/resolv.conf, so the id read from mountinfo (and the hostname) is the OTHER container's.
 *    The guard then judges the sidecar's mounts: a correct panel is refused (exit 1) and a wrong one
 *    passes when the sidecar happens to mount the path.
 * T: `--tmpfs` / compose `tmpfs:` below DATA_PATH is not in `Mounts` (Docker lists it under
 *    HostConfig.Tmpfs), so a same-path bind with a tmpfs over `projects/` passes while the host
 *    cannot see a single project file.
 *
 * The guard's verdict must agree with the process's own mount table (/proc/self/mountinfo).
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

function deps(mountinfo: string, byId: Record<string, InspectedContainer>, hostname: string): GuardDeps & { inspected: string[] } {
  const inspected: string[] = []
  return {
    inspected,
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error(`ENOENT ${p}`)
    },
    hostname: () => hostname,
    listContainers: async () => [],
    inspect: async (id) => {
      inspected.push(id)
      const c = byId[id]
      if (!c) throw new Error(`Docker API answered 404 for container ${id.slice(0, 12)}`)
      return c
    },
  }
}

const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })
const sockMount = bind('/var/run/docker.sock', '/var/run/docker.sock')

describe('R2-N: panel in another container\'s network namespace (network_mode: container:<sidecar>)', () => {
  it('does not refuse a CORRECT same-path panel because the sidecar has no such mount', async () => {
    // Own mount table: DATA_PATH is a bind at the same path. /etc/* and the hostname are the sidecar's.
    const mountinfo = [ROOT, etcFrom(SIDECAR), SOCK, dataBind(DATA)].join('\n')
    const d = deps(
      mountinfo,
      {
        [SIDECAR]: { Mounts: [] } as InspectedContainer,
        [SELF]: { Mounts: [bind(DATA, DATA), sockMount] } as InspectedContainer,
      },
      SIDECAR.slice(0, 12)
    )
    const r = await checkDataPath(d)
    // Either the guard finds its own container (ok) or it says it cannot tell (unverified):
    // judging the sidecar and exiting 1 on a correct deployment is wrong.
    expect(r.status).not.toBe('mismatch')
  })

  it('does not PASS a wrong panel because the sidecar happens to mount the path same-path', async () => {
    // Own mount table: nothing at DATA_PATH (it lives in the container's own overlay).
    const mountinfo = [ROOT, etcFrom(SIDECAR), SOCK].join('\n')
    const d = deps(
      mountinfo,
      {
        [SIDECAR]: { Mounts: [bind(DATA, DATA)] } as InspectedContainer,
        [SELF]: { Mounts: [sockMount] } as InspectedContainer,
      },
      SIDECAR.slice(0, 12)
    )
    const r = await checkDataPath(d)
    expect(r.status).not.toBe('ok')
  })
})

describe('R2-T: tmpfs below DATA_PATH (docker run --tmpfs / compose tmpfs:)', () => {
  it('is a mismatch naming the tmpfs path, although Mounts only lists the same-path bind', async () => {
    const tmpfsLine = `52 51 0:60 / ${DATA}/projects rw,nosuid,nodev,noexec - tmpfs tmpfs rw`
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, dataBind(DATA), tmpfsLine].join('\n')
    const container = {
      Mounts: [bind(DATA, DATA), sockMount],
      HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } },
    } as unknown as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(`${DATA}/projects`)
  })

  it('control: the same setup without the tmpfs is ok', async () => {
    const mountinfo = [ROOT, etcFrom(SELF), SOCK, dataBind(DATA)].join('\n')
    const container = { Mounts: [bind(DATA, DATA), sockMount], HostConfig: { Tmpfs: {} } } as unknown as InspectedContainer
    const r = await checkDataPath(deps(mountinfo, { [SELF]: container }, SELF.slice(0, 12)))
    expect(r).toMatchObject({ status: 'ok' })
  })
})
