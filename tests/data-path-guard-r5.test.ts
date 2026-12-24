/**
 * Reviewer acceptance, round 5: the shared-netns check misses the sharer when the own id came from
 * the hostname fallback (a 12-hex short id).
 *
 * A panel that brings its own /etc/hosts, /etc/hostname and /etc/resolv.conf (common under
 * `network_mode: container:<x>`, where Docker refuses --add-host/--dns) has no
 * `containers/<64 hex>/` line in /proc/self/mountinfo, so `findSelfContainerId` falls back to the
 * hostname, which in a shared namespace is the SIDECAR's short id. Docker always records the
 * sharer's NetworkMode as `container:<full 64-hex id>` (live: name, 4-char and 12-char prefixes and
 * a rename all list the full id). The matcher only tests `id.startsWith(target)` and
 * `listed.Id === id`, so a short id never matches and the sidecar's same-path answer passes.
 * Reproduced live: ~/.cache/smt-tmp/rev-a/r5/live-r5b.log (B1, B2: status ok).
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SIDECAR = '7c88bc6bae6a' + 'd'.repeat(52)
const PANEL = 'e'.repeat(64)
const OTHER = '7c88bc6bae6b' + 'f'.repeat(52)
const DATA = '/srv/smt'

const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
// The panel's own /etc files: binds from an operator directory, no containers/<id>/ path.
const ownEtc = ['hostname', 'hosts', 'resolv.conf']
  .map((f, i) => `${40 + i} 30 8:1 /opt/panel-etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
  .join('\n')
const bindLine = (root: string, point: string, dev: string) => `51 30 ${dev} ${root} ${point} rw - ext4 /dev/sdb1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

type Listed = { Id: string; Names?: string[]; HostConfig?: { NetworkMode?: string } }

function deps(mountinfo: string, answer: InspectedContainer, list: Listed[], inspected: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    // UTS namespace of the sidecar: its default hostname, the 12-hex short id.
    hostname: () => SIDECAR.slice(0, 12),
    inspect: async (id: string) => {
      inspected.push(id)
      return answer
    },
    listContainers: async () => list,
  } as unknown as GuardDeps
}

// The real API answer carries the full Id; the sidecar mounts DATA same-path; no UpperDir.
const sidecarAnswer = { Id: SIDECAR, Name: '/vpn', Mounts: [bind(DATA, DATA)] } as InspectedContainer
const withSharer: Listed[] = [
  { Id: SIDECAR, Names: ['/vpn'], HostConfig: { NetworkMode: 'bridge' } },
  { Id: PANEL, Names: ['/panel'], HostConfig: { NetworkMode: `container:${SIDECAR}` } },
]

afterEach(() => resetDataPathGuardCache())

describe('round 5: shared netns is detected when the own id is the short id from the hostname', () => {
  it('the hostname fallback is what the guard inspects here (precondition)', async () => {
    const inspected: string[] = []
    const mi = [rootNoUpper, ownEtc, bindLine('/smt', DATA, '8:17')].join('\n')
    await checkDataPath(deps(mi, sidecarAnswer, withSharer, inspected))
    expect(inspected).toEqual([SIDECAR.slice(0, 12)])
  })

  it('a wrong panel whose bind is a directory on another disk (root /smt) is not ok', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine('/smt', DATA, '8:17')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, withSharer))
    expect(r.status).toBe('unverified')
  })

  it('a wrong panel whose bind is the root of another disk (root /) is not ok', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine('/', DATA, '8:17')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, withSharer))
    expect(r.status).toBe('unverified')
  })

  it('a correct panel in the sidecar netns is unverified, never a mismatch', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine(DATA, DATA, '8:1')].join('\n')
    const r = await checkDataPath(deps(mi, sidecarAnswer, withSharer))
    expect(r.status).toBe('unverified')
  })

  it('a sharer listed only by the full id is found even when the inspect answer has no Id', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine('/smt', DATA, '8:17')].join('\n')
    const noId: InspectedContainer = { Name: '/vpn', Mounts: [bind(DATA, DATA)] }
    const r = await checkDataPath(deps(mi, noId, withSharer))
    expect(r.status).not.toBe('ok')
  })

  it('control: short id, nobody shares the namespace, correct bind -> ok', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine(DATA, DATA, '8:1')].join('\n')
    const alone: Listed[] = [{ Id: SIDECAR, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]
    const r = await checkDataPath(deps(mi, sidecarAnswer, alone))
    expect(r.status).toBe('ok')
  })

  it('control: a sharer of ANOTHER container whose id differs after the 12th char does not block', async () => {
    const mi = [rootNoUpper, ownEtc, bindLine(DATA, DATA, '8:1')].join('\n')
    const list: Listed[] = [
      { Id: SIDECAR, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } },
      { Id: OTHER, Names: ['/other'], HostConfig: { NetworkMode: 'bridge' } },
      { Id: PANEL, Names: ['/x'], HostConfig: { NetworkMode: `container:${OTHER}` } },
    ]
    const r = await checkDataPath(deps(mi, sidecarAnswer, list))
    expect(r.status).toBe('ok')
  })
})
