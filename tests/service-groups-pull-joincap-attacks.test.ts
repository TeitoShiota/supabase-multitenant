import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 3): the pull's process cap must honour SMT_PULL_TIMEOUT_MS no matter
 * which caller happened to start the pull.
 *
 * The cap is fixed when the pull process starts. The Studio gateway passes a short wait (45 s), so
 * when it starts the pull the cap is computed from 45 s. A request from the services API that then
 * joins the same pull waits for the configured SMT_PULL_TIMEOUT_MS. If that is above the cap, the
 * process is killed while the API caller is still inside the wait the operator configured, which is
 * the "SMT_PULL_TIMEOUT_MS above 1 h is cut to 1 h" defect again, only reached through a join.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  pending: [] as Array<() => void>,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))

vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (
    cmd: string,
    opts: { timeout: number }
  ) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push({ args, timeout: opts.timeout })
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nstudio\nmeta\n', stderr: '' }
    if (args.startsWith('pull')) await new Promise<void>((resolve) => mocks.pending.push(resolve))
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { STUDIO_PULL_WAIT_MS, applyServiceGroups } from '@/lib/service-groups'

const HOUR = 60 * 60 * 1000
const pulls = () => mocks.calls.filter((c) => c.args.startsWith('pull'))

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
})

afterEach(async () => {
  for (const r of mocks.pending.splice(0)) r()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
  delete process.env.SMT_PULL_TIMEOUT_MS
})

describe('attack: a long configured wait joins a pull started by a short-wait caller', () => {
  it('the pull process started by the Studio wait outlives SMT_PULL_TIMEOUT_MS', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = String(3 * HOUR)
    const groups = ['core', 'dashboard']
    // Studio opens first and starts the pull with its short wait.
    const studio = applyServiceGroups({ projectDir: '/p/join-cap-a', groups, pullWaitMs: STUDIO_PULL_WAIT_MS })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    expect(pulls()).toHaveLength(1)

    // The services API asks for the same groups and joins, waiting the configured 3 h.
    const api = applyServiceGroups({ projectDir: '/p/join-cap-a', groups })
    api.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    expect(pulls()).toHaveLength(1)

    expect(pulls()[0].timeout).toBeGreaterThan(3 * HOUR)
  })

  it('a joined 3 h wait is not ended by the process cap at 1 h', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = String(3 * HOUR)
    const groups = ['core', 'dashboard']
    const studio = applyServiceGroups({ projectDir: '/p/join-cap-b', groups, pullWaitMs: STUDIO_PULL_WAIT_MS })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    const api = applyServiceGroups({ projectDir: '/p/join-cap-b', groups })
    let settled = false
    api.then(
      () => (settled = true),
      () => (settled = true)
    )
    // Model exec: the pull process dies when its own timeout passes. Advance to 2 h: the API caller
    // is still inside its configured 3 h wait, so the process must still be running.
    const cap = pulls()[0].timeout
    await vi.advanceTimersByTimeAsync(2 * HOUR)
    expect(cap).toBeGreaterThan(2 * HOUR)
    expect(settled).toBe(false)
  })

  it('control: with the default wait the cap stays 1 h when Studio starts the pull', async () => {
    const studio = applyServiceGroups({
      projectDir: '/p/join-cap-c',
      groups: ['core', 'dashboard'],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
    })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    expect(pulls()[0].timeout).toBe(HOUR)
  })
})

describe('round 3: the cap follows the configured timeout, not the starting caller', () => {
  it('a caller with a wait longer than the configured timeout still ends before the process cap', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = String(HOUR / 2)
    const api = applyServiceGroups({ projectDir: '/p/join-cap-d', groups: ['core', 'dashboard'], pullWaitMs: 5 * HOUR })
    api.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    expect(pulls()[0].timeout).toBeGreaterThan(5 * HOUR)
  })

  it('the cap is clamped so a huge configured timeout cannot make an instant timer', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = String(2 ** 31 - 1)
    const studio = applyServiceGroups({ projectDir: '/p/join-cap-e', groups: ['core', 'dashboard'], pullWaitMs: STUDIO_PULL_WAIT_MS })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    expect(pulls()[0].timeout).toBe(2 ** 31 - 1)
  })
})
