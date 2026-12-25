import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 2): the pull's own hard cap.
 *
 * The pull runs as one `docker compose pull` with an exec timeout (the "hard cap") that is separate
 * from how long a caller waits. When that cap fires, compose is killed and the download is cancelled
 * (exec kills it, compose exits 255 with `killed: true`). Two things must then hold:
 *
 * - An operator who sets SMT_PULL_TIMEOUT_MS above the cap gets the wait they asked for; the pull
 *   process is not killed before the configured wait ends.
 * - A caller still waiting when the pull process is killed is not told "the download continues in the
 *   background": nothing continues, the next try starts from zero.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  pending: [] as Array<{ resolve: () => void; reject: (e: Error) => void }>,
  pull: 'hang' as 'hang' | 'killed',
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
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\n', stderr: '' }
    if (args.startsWith('pull')) {
      if (mocks.pull === 'killed') throw capKill(args)
      await new Promise<void>((resolve, reject) => mocks.pending.push({ resolve, reject }))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups } from '@/lib/service-groups'

/** What exec throws when its own timeout kills compose (compose traps SIGTERM and exits 255). */
function capKill(args: string): Error {
  return Object.assign(new Error(`Command failed: docker compose ${args}\n db Pulling \n db Interrupted \n`), {
    killed: true,
    signal: null,
    code: 255,
    stdout: '',
    stderr: ' db Pulling \n db Interrupted \n',
  })
}

const pullCall = () => mocks.calls.find((c) => c.args.startsWith('pull'))!

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
  mocks.pull = 'hang'
  delete process.env.SMT_PULL_TIMEOUT_MS
})

afterEach(async () => {
  for (const p of mocks.pending.splice(0)) p.resolve()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
  delete process.env.SMT_PULL_TIMEOUT_MS
})

describe('attack: the pull hard cap', () => {
  it('honours an SMT_PULL_TIMEOUT_MS above the hard cap: the pull process outlives the configured wait', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = String(2 * 60 * 60 * 1000)
    const result = applyServiceGroups({ projectDir: '/p/cap-a', groups: ['core'] }).catch((e) => e)
    await vi.advanceTimersByTimeAsync(10)
    expect(pullCall().timeout).toBeGreaterThanOrEqual(2 * 60 * 60 * 1000)
    mocks.pending[0].resolve()
    await vi.advanceTimersByTimeAsync(10)
    expect((await result).started).toEqual(['db', 'auth', 'rest'])
  })

  it('a caller still waiting when the pull process is killed is not told the download continues', async () => {
    mocks.pull = 'killed'
    const err = await applyServiceGroups({ projectDir: '/p/cap-b', groups: ['core'] }).catch((e) => e)
    expect(err).toBeInstanceOf(Error)
    expect(err.message).not.toMatch(/continues in the background/)
    // Still a clean, user-facing message about the download, not the raw compose log.
    expect(err.message).toMatch(/db, auth, rest/)
    expect(err.message).not.toMatch(/Interrupted|Pulling|Command failed/)
    // And `up -d` never ran on half-pulled images.
    expect(mocks.calls.some((c) => c.args.startsWith('up'))).toBe(false)
  })

  it('a retry that joined the pull is not told it continues when the pull process is then killed', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = '1000'
    const first = applyServiceGroups({ projectDir: '/p/cap-c', groups: ['core'] }).catch((e) => e)
    await vi.advanceTimersByTimeAsync(1000)
    // The first caller gave up while the pull was really still running: that message is true.
    expect((await first).message).toMatch(/continues in the background/)

    process.env.SMT_PULL_TIMEOUT_MS = '600000'
    const retry = applyServiceGroups({ projectDir: '/p/cap-c', groups: ['core'] }).catch((e) => e)
    await vi.advanceTimersByTimeAsync(10)
    expect(mocks.calls.filter((c) => c.args.startsWith('pull'))).toHaveLength(1)
    // Now the pull process hits its own cap and is killed.
    mocks.pending.shift()!.reject(capKill('pull --policy missing db auth rest'))
    await vi.advanceTimersByTimeAsync(10)
    const err = await retry
    expect(err.message).not.toMatch(/continues in the background/)
    expect(err.message).not.toMatch(/Interrupted|Pulling|Command failed/)
  })
})
