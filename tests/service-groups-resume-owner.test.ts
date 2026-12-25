import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * A finished pause or delete stops owning the project, even while a stale enable that started
 * before it is still active in its image download.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<() => void>,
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
    if (args.startsWith('pull') && args.split(' ').includes('storage')) {
      await new Promise<void>((resolve) => mocks.pending.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import {
  ServiceGroupError,
  applyServiceGroups,
  generationStateSize,
  runExclusiveChange,
  STUDIO_PULL_WAIT_MS,
} from '@/lib/service-groups'

const DIR = '/p/owner/acme'
const studio = () =>
  applyServiceGroups({
    projectDir: DIR,
    groups: ['core', 'dashboard'],
    pullWaitMs: STUDIO_PULL_WAIT_MS,
    supersede: false,
  })
const ups = (from: number) => mocks.calls.slice(from).filter((c) => c.startsWith('up '))

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
})

afterEach(async () => {
  for (const r of mocks.pending.splice(0)) r()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('a finished pause does not own the project', () => {
  it('lets Studio act at once (inside the settle window) while a stale enable still downloads', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    await runExclusiveChange(DIR, async () => {
      mocks.calls.push('stop')
    })
    const at = mocks.calls.length
    await expect(studio()).resolves.toBeDefined()
    expect(ups(at).some((c) => c.split(' ').includes('studio'))).toBe(true)
    expect(ups(at).some((c) => c.split(' ').includes('storage'))).toBe(false)
  })

  it('still refuses a Studio call that arrives while the pause command runs', async () => {
    let finish!: () => void
    const pause = runExclusiveChange(DIR, () => new Promise<void>((r) => (finish = r)))
    await vi.advanceTimersByTimeAsync(1)
    await expect(studio()).rejects.toBeInstanceOf(ServiceGroupError)
    finish()
    await pause
  })

  it('keeps refusing the stale enable after the pause returned', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      (e: unknown) => (e as Error).message
    )
    await vi.advanceTimersByTimeAsync(5)
    await runExclusiveChange(DIR, async () => undefined)
    await studio()
    const at = mocks.calls.length
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    expect(await outcome).toMatch(/replaced by a newer change/)
    expect(ups(at).some((c) => c.split(' ').includes('storage'))).toBe(false)
  })

  it('leaves no state behind', async () => {
    await runExclusiveChange(DIR, async () => undefined)
    await studio()
    expect(generationStateSize()).toBe(0)
  })
})
