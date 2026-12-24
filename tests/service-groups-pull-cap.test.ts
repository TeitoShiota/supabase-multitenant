import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/** The pull process cap follows SMT_PULL_TIMEOUT_MS (never shorter than the wait) and fits a timer. */

const mocks = vi.hoisted(() => ({
  pullTimeouts: [] as number[],
  release: [] as Array<() => void>,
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
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\n', stderr: '' }
    if (args.startsWith('pull')) {
      mocks.pullTimeouts.push(opts.timeout)
      await new Promise<void>((resolve) => mocks.release.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups } from '@/lib/service-groups'

const HOUR = 60 * 60 * 1000
const MAX_TIMER_MS = 2 ** 31 - 1

beforeEach(() => {
  vi.useFakeTimers()
  mocks.pullTimeouts.length = 0
  mocks.release.length = 0
})

afterEach(async () => {
  for (const r of mocks.release.splice(0)) r()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
  delete process.env.SMT_PULL_TIMEOUT_MS
})

async function pullCapFor(env: string | undefined, pullWaitMs?: number): Promise<number> {
  if (env === undefined) delete process.env.SMT_PULL_TIMEOUT_MS
  else process.env.SMT_PULL_TIMEOUT_MS = env
  mocks.pullTimeouts.length = 0
  const run = applyServiceGroups({ projectDir: `/p/cap-${env}-${pullWaitMs}`, groups: ['core'], pullWaitMs })
  await vi.advanceTimersByTimeAsync(5)
  const cap = mocks.pullTimeouts[0]
  for (const r of mocks.release.splice(0)) r()
  await vi.advanceTimersByTimeAsync(5)
  await run
  return cap
}

describe('pull process cap', () => {
  it('is 1 h by default and for waits shorter than that', async () => {
    expect(await pullCapFor(undefined)).toBe(HOUR)
    expect(await pullCapFor('1000')).toBe(HOUR)
    expect(await pullCapFor(undefined, 45_000)).toBe(HOUR)
  })

  it('is longer than a configured wait above 1 h, so the process is not killed first', async () => {
    const cap = await pullCapFor(String(3 * HOUR))
    expect(cap).toBeGreaterThan(3 * HOUR)
  })

  it('never exceeds what a timer can hold (a larger value would fire at once)', async () => {
    expect(await pullCapFor(String(MAX_TIMER_MS))).toBeLessThanOrEqual(MAX_TIMER_MS)
    expect(await pullCapFor(String(MAX_TIMER_MS), MAX_TIMER_MS)).toBeLessThanOrEqual(MAX_TIMER_MS)
  })
})
