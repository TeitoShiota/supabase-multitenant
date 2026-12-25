import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * A Studio call (supersede: false) never acts against a change that owns the project: not while it
 * runs (pause, delete, disable), and not in the moment after it, before the route has stored the
 * new ENABLED_SERVICES.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  hold: null as null | { match: string; waiters: Array<() => void> },
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))
vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push(args)
    if (args.startsWith('config')) {
      return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\nstudio\nmeta\n', stderr: '' }
    }
    if (mocks.hold && args.startsWith(mocks.hold.match)) {
      await new Promise<void>((resolve) => mocks.hold!.waiters.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import {
  applyServiceGroups,
  generationStateSize,
  runExclusiveChange,
  STUDIO_PULL_WAIT_MS,
} from '@/lib/service-groups'

const studio = (projectDir: string, stored: string[]) =>
  applyServiceGroups({
    projectDir,
    groups: [...stored, 'dashboard'],
    pullWaitMs: STUDIO_PULL_WAIT_MS,
    supersede: false,
  })

const upsAfter = (index: number) => mocks.calls.slice(index).filter((c) => c.startsWith('up '))

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.hold = null
})

afterEach(async () => {
  mocks.hold?.waiters.splice(0).forEach((r) => r())
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('a Studio call after a change finished, before its state is stored', () => {
  it('does not start storage again right after a disable returned', async () => {
    const dir = '/p/settle-disable'
    await applyServiceGroups({ projectDir: dir, groups: ['core'] })
    const stoppedAt = mocks.calls.findIndex((c) => c.startsWith('stop ') && c.includes('storage'))
    expect(stoppedAt).toBeGreaterThan(-1)

    // The route is still writing ENABLED_SERVICES=core; Studio reads the old core,storage.
    await studio(dir, ['core', 'storage'])

    const restarted = upsAfter(stoppedAt + 1).filter((c) => c.split(' ').includes('storage'))
    expect(restarted).toEqual([])
    // It still brings the dashboard up.
    expect(upsAfter(stoppedAt + 1).some((c) => c.split(' ').includes('studio'))).toBe(true)
  })

  it('acts normally once a pause or delete has returned (the pause no longer owns the project)', async () => {
    const dir = '/p/settle-pause'
    await runExclusiveChange(dir, async () => {
      mocks.calls.push('stop')
    })
    const at = mocks.calls.indexOf('stop')
    // A finished pause owns nothing: Studio behaves as it did before this card (the service layer
    // must not keep refusing after the command is over, e.g. resume then Studio within seconds).
    await expect(studio(dir, ['core'])).resolves.toBeDefined()
    expect(upsAfter(at + 1).length).toBeGreaterThan(0)
  })

  it('refuses a Studio call that joins a pause in flight with a clean error', async () => {
    const dir = '/p/settle-pause-live'
    let finish!: () => void
    const pause = runExclusiveChange(dir, async () => {
      mocks.calls.push('stop')
      await new Promise<void>((resolve) => (finish = resolve))
    })
    await vi.advanceTimersByTimeAsync(1)
    await expect(studio(dir, ['core'])).rejects.toThrow(/paused or deleted/)
    finish()
    await pause
    expect(upsAfter(0)).toEqual([])
  })

  it('goes back to normal after the grace period', async () => {
    const dir = '/p/settle-expiry'
    await applyServiceGroups({ projectDir: dir, groups: ['core'] })
    await vi.advanceTimersByTimeAsync(11_000)
    const before = mocks.calls.length
    await studio(dir, ['core', 'storage'])
    expect(upsAfter(before).some((c) => c.split(' ').includes('storage'))).toBe(true)
  })

  it('does not hold back a real new change (supersede) inside the grace period', async () => {
    const dir = '/p/settle-real'
    await applyServiceGroups({ projectDir: dir, groups: ['core'] })
    const before = mocks.calls.length
    await applyServiceGroups({ projectDir: dir, groups: ['core', 'storage'] })
    expect(upsAfter(before).some((c) => c.split(' ').includes('storage'))).toBe(true)
  })

  it('does not hold back a Studio call that asks for the same set as the change', async () => {
    const dir = '/p/settle-same'
    await applyServiceGroups({ projectDir: dir, groups: ['core', 'storage', 'dashboard'] })
    const before = mocks.calls.length
    await studio(dir, ['core', 'storage'])
    expect(upsAfter(before).some((c) => c.split(' ').includes('storage'))).toBe(true)
  })

  it('does not hold back another project', async () => {
    await applyServiceGroups({ projectDir: '/p/settle-a', groups: ['core'] })
    const before = mocks.calls.length
    await studio('/p/settle-b', ['core', 'storage'])
    expect(upsAfter(before).some((c) => c.split(' ').includes('storage'))).toBe(true)
  })

  it('leaves no in-flight state behind', async () => {
    await applyServiceGroups({ projectDir: '/p/settle-leak', groups: ['core'] })
    await studio('/p/settle-leak', ['core'])
    expect(generationStateSize()).toBe(0)
  })
})
