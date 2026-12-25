/**
 * Reviewer acceptance, round 10 (fable-early review). Class: the guard decides from CONFIG (the
 * daemon's inspect answer for a container it believes is itself) instead of from what the host
 * daemon can actually see. Live evidence: ~/.cache/smt-tmp/rev-a/r10/live-r10.log (Z1-Z4, D1, N1).
 *
 * The new seam: `hostSees(dir)` answers whether the HOST daemon finds, at the same absolute path, a
 * file this process just wrote into `dir` ('yes' | 'no' | 'unknown'). The verdict must follow it,
 * whatever the inspect answer, the /etc files or the network namespace say.
 * (The unused stubs for the old identity machinery were dropped with it; assertions are unchanged.)
 */
import { describe, expect, it } from 'vitest'

import { assertDataPath, checkDataPath, type GuardDeps } from '../src/lib/data-path-guard'

const ID = 'a'.repeat(64)
const DATA = '/srv/smt'
const MOUNTINFO =
  `4 2 8:1 /var/lib/docker/containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n` +
  `9 2 8:1 / ${DATA} rw - ext4 /dev/sda1 rw\n`
type Seen = 'yes' | 'no' | 'unknown'
type Probe = (dir: string) => Promise<Seen>

/** What the daemon says about a perfectly configured panel: DATA_PATH bound at the same path. */
const perfect = { Id: ID, Name: '/panel', Mounts: [{ Type: 'bind', Source: DATA, Destination: DATA, RW: true }] }
/** A sidecar whose network namespace (and /etc/hostname) the panel shares: it has no data mount. */
const sidecar = { Id: ID, Name: '/vpn', Mounts: [] }

function deps(hostSees: Probe, over: { env?: Record<string, string | undefined>; inspected?: object; inContainer?: boolean } = {}): GuardDeps {
  const inspected = over.inspected ?? perfect
  return {
    env: over.env ?? { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => over.inContainer !== false && p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo' && over.inContainer !== false) return MOUNTINFO
      throw new Error(`ENOENT ${p}`)
    },
    hostname: () => ID.slice(0, 12),
    inspect: async () => inspected,
    hostSees,
  } as unknown as GuardDeps
}

const always =
  (answer: Seen): Probe =>
  async () =>
    answer


describe('R10: the verdict follows what the host daemon sees, not what the configuration says', () => {
  it('Z1/Z2: a perfect same-path bind in the inspect answer is a mismatch when the host does not find our file', async () => {
    // Live: the host mounted (or lazily unmounted) a filesystem at DATA_PATH after the container started.
    const r = await checkDataPath(deps(always('no')))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(DATA)
  })

  it('Z3: the data directory root is seen but the projects directory is not (a symlinked component, a nested mount)', async () => {
    const probed: string[] = []
    const r = await checkDataPath(
      deps(async (dir) => {
        probed.push(dir)
        return dir === DATA ? 'yes' : 'no'
      })
    )
    expect(probed).toContain(`${DATA}/projects`)
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain(`${DATA}/projects`)
  })

  it('an unknown probe answer is unverified: never ok, and not a startup-killing mismatch either', async () => {
    const r = await checkDataPath(deps(always('unknown')))
    expect(r.status).toBe('unverified')
  })

  it('a probe that throws is unverified, not a crash', async () => {
    const r = await checkDataPath(
      deps(async () => {
        throw new Error('socket hang up')
      })
    )
    expect(r.status).toBe('unverified')
  })

  it('Z4: an earlier ok does not survive the host changing its mounts (no permanent cache before compose)', async () => {
    let answer: Seen = 'yes'
    const d = deps(async () => answer)
    await expect(assertDataPath(d)).resolves.toMatchObject({ status: 'ok' })
    answer = 'no'
    await expect(assertDataPath(d)).rejects.toThrow(/DATA_PATH|data directory/i)
  })

  it('N1: a correct panel in a sidecar network namespace is ok (identity no longer decides)', async () => {
    const r = await checkDataPath(deps(always('yes'), { inspected: sidecar }))
    expect(r.status).toBe('ok')
  })

  it('D1: a container without SUPABASE_MULTITENANT_MODE writes projects into its own layer: not ok', async () => {
    // Live: the image does not set the mode, so paths.ts uses <cwd>/supabase-projects inside the container.
    const r = await checkDataPath(deps(always('no'), { env: { DATA_PATH: DATA } }))
    expect(r.status).not.toBe('ok')
  })
})

describe('R10 controls (must pass before and after)', () => {
  it('a correct panel is ok', async () => {
    const r = await checkDataPath(deps(always('yes')))
    expect(r.status).toBe('ok')
  })

  it('not in a container: ok without asking the daemon anything', async () => {
    let asked = 0
    const r = await checkDataPath(
      deps(
        async () => {
          asked++
          return 'no'
        },
        { inContainer: false }
      )
    )
    expect(r).toMatchObject({ status: 'ok', reason: 'not-in-container' })
    expect(asked).toBe(0)
  })

  it('DATA_PATH_GUARD_DISABLED=1 still switches the guard off', async () => {
    const r = await checkDataPath(deps(always('no'), { env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA, DATA_PATH_GUARD_DISABLED: '1' } }))
    expect(r).toMatchObject({ status: 'ok', reason: 'disabled' })
  })
})
