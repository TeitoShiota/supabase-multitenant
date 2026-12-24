/**
 * Reviewer acceptance, round 4: a false `ok` is still possible in a sidecar network namespace.
 *
 * With the containerd snapshotter (Docker 29 default, `docker info` driver-type
 * io.containerd.snapshotter.v1) `GraphDriver.Data.UpperDir` is absent, so the writable-layer proof
 * never runs and only the per-bind source check is left. That check accepts any mountinfo root
 * that is a path suffix of the daemon's Source, or `/`. A wrong panel whose DATA_PATH bind comes
 * from ANOTHER filesystem (a second disk: root `/smt` or `/`) therefore passes on the sidecar's
 * same-path answer. Reproduced live: ~/.cache/smt-tmp/rev-a/r4/live-r4.log (A1, A2).
 *
 * Contract used here (rename if you choose another shape, keep the semantics): `GuardDeps` gains
 * `listContainers()`, i.e. `GET /containers/json`, returning `{ Id, Names?, HostConfig: { NetworkMode } }`.
 * When another container joins the inspected container's network namespace
 * (`NetworkMode: container:<id or name>`), the inspected one may not be us, so the guard must not
 * return `ok` unless the writable layer proves identity. A failed list call is `unverified`, never `ok`.
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SIDECAR = 'b'.repeat(64)
const PANEL = 'c'.repeat(64)
const DATA = '/srv/smt'

const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const rootUpper = (u: string) => `30 20 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=${u},workdir=/w`
// Under network_mode container:<sidecar> these three are the SIDECAR's files.
const etc = (id: string) =>
  ['hostname', 'hosts', 'resolv.conf']
    .map((f, i) => `${40 + i} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`)
    .join('\n')
const bindLine = (root: string, point: string, dev = '8:1') => `51 30 ${dev} ${root} ${point} rw - ext4 /dev/sdb1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

type Listed = { Id: string; Names?: string[]; HostConfig?: { NetworkMode?: string } }

function deps(mountinfo: string, answer: InspectedContainer, list: () => Promise<Listed[]>): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => SIDECAR.slice(0, 12),
    inspect: async () => answer,
    listContainers: list,
    visibleToDaemon: async (_id: string, p: string) => !['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].includes(p),
  } as unknown as GuardDeps
}

// The sidecar mounts DATA at the same path; the daemon has no UpperDir (containerd snapshotter).
const sidecarAnswer: InspectedContainer = { Name: '/vpn', Mounts: [bind(DATA, DATA)] }
const sharers = async (): Promise<Listed[]> => [
  { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
  { Id: PANEL, Names: ['/panel'], HostConfig: { NetworkMode: `container:${SIDECAR}` } },
]

afterEach(() => resetDataPathGuardCache())

describe('round 4: no false ok in a sidecar netns without an UpperDir', () => {
  it('a wrong panel whose bind is a directory on another disk (root /smt) is not ok', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine('/smt', DATA, '8:17')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, sharers))
    expect(r.status).not.toBe('ok')
  })

  it('a wrong panel whose bind is the root of another disk (root /) is not ok', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine('/', DATA, '8:17')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, sharers))
    expect(r.status).not.toBe('ok')
  })

  it('a sharer named by container name (container:vpn) counts too', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine('/', DATA, '8:17')].join('\n')
    const byName = async (): Promise<Listed[]> => [
      { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
      { Id: PANEL, Names: ['/panel'], HostConfig: { NetworkMode: 'container:vpn' } },
    ]
    expect((await checkDataPath(deps(mi, sidecarAnswer, byName))).status).not.toBe('ok')
  })

  it('a failed container list without an UpperDir proof is unverified, never ok', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine('/', DATA, '8:17')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, async () => { throw new Error('Docker API answered 500') }))
    expect(r.status).toBe('unverified')
  })

  // control: ok if you can prove identity another way (e.g. a nonce file read back through
  // GET /containers/<candidate>/archive), unverified otherwise; never a mismatch (that would exit 1).
  it('control: a CORRECT panel in a sidecar netns is never a mismatch', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine(DATA, DATA)].join('\n')
    expect((await checkDataPath(deps(mi, sidecarAnswer, sharers))).status).not.toBe('mismatch')
  })

  // controls: must keep passing
  it('control: no sharers, DATA_PATH on its own disk (root /), no UpperDir -> ok', async () => {
    const mi = [rootNoUpper, etc(SIDECAR), bindLine('/', DATA, '8:17')].join('\n')
    const alone = async (): Promise<Listed[]> => [{ Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } }]
    expect((await checkDataPath(deps(mi, sidecarAnswer, alone))).status).toBe('ok')
  })

  it('control: sharers exist but the UpperDir proves identity -> ok', async () => {
    const u = '/var/lib/docker/overlay2/self/diff'
    const mi = [rootUpper(u), etc(SIDECAR), bindLine(DATA, DATA)].join('\n')
    const answer: InspectedContainer = { ...sidecarAnswer, GraphDriver: { Data: { UpperDir: u } } }
    expect((await checkDataPath(deps(mi, answer, sharers))).status).toBe('ok')
  })
})
