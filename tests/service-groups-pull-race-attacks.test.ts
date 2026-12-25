import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 3): two different changes to one project while a download runs.
 *
 * Before this change `up -d` (with its pull inside) was bounded by 120 s. Now a request can sit in
 * the pull for up to SMT_PULL_TIMEOUT_MS (15 min) before it runs `up -d`. A user who enables storage,
 * sees it "hang", and disables it again (second tab, retry, or a script) gets a disable that finishes
 * at once and then, minutes later, the stale enable starts storage anyway. The last thing the user
 * asked for was "off"; the project must end up off.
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
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\n', stderr: '' }
    // Only a pull that includes storage downloads anything; core images are already present.
    if (args.startsWith('pull') && args.includes('storage')) {
      await new Promise<void>((resolve) => mocks.pending.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups } from '@/lib/service-groups'

/** Replay the compose calls and report whether storage is running at the end. */
function storageRunningAtEnd(): boolean {
  let running = false
  for (const c of mocks.calls) {
    const words = c.split(' ')
    if (words[0] === 'up' && words.includes('storage')) running = true
    if (words[0] === 'stop' && words.includes('storage')) running = false
  }
  return running
}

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

describe('attack: a newer change lands while an older one is still downloading', () => {
  it('enable storage, then disable it during the download: storage ends up stopped', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/race-a', groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)

    // The user turns storage off again while the download is still running.
    await applyServiceGroups({ projectDir: '/p/race-a', groups: ['core'] })

    // The download finishes; the stale enable must not start storage after the newer "off".
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await enable.catch(() => undefined)

    expect(storageRunningAtEnd()).toBe(false)
  })

  it('the stale enable does not report success (the caller would store storage as enabled)', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/race-b', groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      () => 'rejected'
    )
    await vi.advanceTimersByTimeAsync(5)
    await applyServiceGroups({ projectDir: '/p/race-b', groups: ['core'] })
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    expect(await outcome).toBe('rejected')
  })

  it('control: identical concurrent requests that join one download all succeed', async () => {
    const a = applyServiceGroups({ projectDir: '/p/race-c', groups: ['core', 'storage'] })
    const b = applyServiceGroups({ projectDir: '/p/race-c', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await expect(a).resolves.toBeTruthy()
    await expect(b).resolves.toBeTruthy()
    expect(storageRunningAtEnd()).toBe(true)
  })
})
