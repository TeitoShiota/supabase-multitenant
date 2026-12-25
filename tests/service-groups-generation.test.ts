import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * A change that was overtaken by a newer change to the same project must not act. The pull wait can
 * now last minutes, so an older request can reach `up -d` after a newer one has already finished.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<() => void>,
  failUp: false,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))

vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push(args)
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\n', stderr: '' }
    if (args.startsWith('pull') && args.includes('storage')) {
      await new Promise<void>((resolve) => mocks.pending.push(resolve))
    }
    if (args.startsWith('up') && mocks.failUp) throw new Error('boom')
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { ServiceGroupError, applyServiceGroups, generationStateSize } from '@/lib/service-groups'

const releasePulls = async () => {
  for (const r of mocks.pending.splice(0)) r()
  await vi.advanceTimersByTimeAsync(5)
}
const ups = () => mocks.calls.filter((c) => c.startsWith('up'))
const stops = () => mocks.calls.filter((c) => c.startsWith('stop'))

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
  mocks.failUp = false
})

afterEach(async () => {
  await releasePulls()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('a call overtaken by a newer change to the same project', () => {
  it('throws a clean ServiceGroupError and runs neither up nor stop', async () => {
    const stale = applyServiceGroups({ projectDir: '/p/gen-a', groups: ['core', 'storage'] })
    const outcome = stale.then(
      () => null,
      (e: unknown) => e
    )
    await vi.advanceTimersByTimeAsync(5)
    await applyServiceGroups({ projectDir: '/p/gen-a', groups: ['core'] })
    const upsBefore = ups().length
    const stopsBefore = stops().length
    await releasePulls()
    const error = await outcome
    expect(error).toBeInstanceOf(ServiceGroupError)
    expect((error as ServiceGroupError).timedOut).toBe(false)
    expect((error as ServiceGroupError).message).toMatch(/newer change/)
    expect(ups().length).toBe(upsBefore)
    expect(stops().length).toBe(stopsBefore)
  })

  it('only the call overtaken while it waited is rejected; calls that ran while current succeed', async () => {
    const results: string[] = []
    const run = (label: string, groups: string[]) =>
      applyServiceGroups({ projectDir: '/p/gen-b', groups }).then(
        () => results.push(`${label}:ok`),
        () => results.push(`${label}:superseded`)
      )
    const a = run('a', ['core', 'storage'])
    await vi.advanceTimersByTimeAsync(5)
    const b = run('b', ['core'])
    await vi.advanceTimersByTimeAsync(5)
    const c = run('c', ['core', 'storage'])
    await vi.advanceTimersByTimeAsync(5)
    await releasePulls()
    await Promise.all([a, b, c])
    expect(results.sort()).toEqual(['a:superseded', 'b:ok', 'c:ok'])
  })

  it('an identical newer request does not cancel the older one (a retry or Studio reload)', async () => {
    const first = applyServiceGroups({ projectDir: '/p/gen-c', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    const retry = applyServiceGroups({ projectDir: '/p/gen-c', groups: ['storage', 'core'] })
    await vi.advanceTimersByTimeAsync(5)
    await releasePulls()
    await expect(Promise.all([first, retry])).resolves.toHaveLength(2)
  })

  it('another project is not affected', async () => {
    const one = applyServiceGroups({ projectDir: '/p/gen-d1', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    await applyServiceGroups({ projectDir: '/p/gen-d2', groups: ['core'] })
    await releasePulls()
    await expect(one).resolves.toBeDefined()
  })

  it('a failing newer call still supersedes (the older one must not undo what the user last asked)', async () => {
    const stale = applyServiceGroups({ projectDir: '/p/gen-e', groups: ['core', 'storage'] })
    const outcome = stale.then(
      () => 'ok',
      () => 'rejected'
    )
    await vi.advanceTimersByTimeAsync(5)
    mocks.failUp = true
    await applyServiceGroups({ projectDir: '/p/gen-e', groups: ['core'] }).catch(() => undefined)
    mocks.failUp = false
    await releasePulls()
    expect(await outcome).toBe('rejected')
  })

  it('leaves no state behind: sequential calls on one project are never superseded', async () => {
    await applyServiceGroups({ projectDir: '/p/gen-f', groups: ['core'] })
    await applyServiceGroups({ projectDir: '/p/gen-f', groups: ['core', 'dashboard'] })
    await applyServiceGroups({ projectDir: '/p/gen-f', groups: ['core'] })
    const later = applyServiceGroups({ projectDir: '/p/gen-f', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    await releasePulls()
    await expect(later).resolves.toBeDefined()
    expect(generationStateSize()).toBe(0)
  })
})
