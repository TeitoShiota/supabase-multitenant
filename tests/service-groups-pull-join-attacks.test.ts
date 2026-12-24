import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack case (round 2): callers that joined one pull.
 *
 * Live in the panel image (compose v2.40): three callers on a cold image share one pull, are all
 * released when it ends, and run `up -d` on the same project at the same moment. Two of three then
 * fail with `Conflict. The container name "/<proj>-db-1" is already in use`, a raw compose error the
 * user sees although nothing is wrong. Before the change the same callers raced on `up -d` too, but
 * pulling inside `up` staggered them; joining one pull lines them up exactly.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  pulls: [] as Array<() => void>,
  ups: [] as Array<() => void>,
  upsInFlight: 0,
  maxUpsInFlight: 0,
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
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\n', stderr: '' }
    if (args.startsWith('pull')) await new Promise<void>((resolve) => mocks.pulls.push(resolve))
    if (args.startsWith('up')) {
      mocks.upsInFlight += 1
      mocks.maxUpsInFlight = Math.max(mocks.maxUpsInFlight, mocks.upsInFlight)
      await new Promise<void>((resolve) => mocks.ups.push(resolve))
      mocks.upsInFlight -= 1
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups } from '@/lib/service-groups'

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pulls.length = 0
  mocks.ups.length = 0
  mocks.upsInFlight = 0
  mocks.maxUpsInFlight = 0
  delete process.env.SMT_PULL_TIMEOUT_MS
})

afterEach(async () => {
  for (let i = 0; i < 20 && (mocks.pulls.length || mocks.ups.length); i++) {
    for (const r of mocks.pulls.splice(0)) r()
    for (const r of mocks.ups.splice(0)) r()
    await vi.advanceTimersByTimeAsync(10)
  }
  vi.useRealTimers()
})

describe('attack: callers that joined one pull', () => {
  it('do not run `up -d` on the same project at the same time once the pull ends', async () => {
    const callers = [1, 2, 3].map(() =>
      applyServiceGroups({ projectDir: '/p/join', groups: ['core'] }).catch((e) => e)
    )
    await vi.advanceTimersByTimeAsync(10)
    expect(mocks.calls.filter((c) => c.args.startsWith('pull'))).toHaveLength(1)

    // The download ends: every joined caller is released at once.
    for (const r of mocks.pulls.splice(0)) r()
    await vi.advanceTimersByTimeAsync(10)
    // Let the `up` calls finish one at a time, so a serialised implementation can proceed.
    for (let i = 0; i < 10 && mocks.ups.length; i++) {
      mocks.ups.shift()!()
      await vi.advanceTimersByTimeAsync(10)
    }
    const results = await Promise.all(callers)

    expect(mocks.maxUpsInFlight).toBe(1)
    for (const r of results) expect(r).not.toBeInstanceOf(Error)
  })
})
