import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 4): the Studio gateway is not a user change.
 *
 * Every Studio root load calls applyServiceGroups with the stored set plus `dashboard`. That set
 * differs from a services-API request that is still waiting for its download (the stored set does
 * not contain the new group yet). Opening Studio, or a teammate opening it, must not cancel an
 * enable the user is waiting for: nothing about the wanted services changed. A real change through
 * the services API must still win over a Studio call that is waiting.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<{ match: string; resolve: () => void }>,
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
    // storage and studio images are cold; core images are present.
    for (const match of ['storage', 'studio']) {
      if (args.startsWith('pull') && args.split(' ').includes(match)) {
        await new Promise<void>((resolve) => mocks.pending.push({ match, resolve }))
      }
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { STUDIO_PULL_WAIT_MS, applyServiceGroups } from '@/lib/service-groups'

const release = async (match: string) => {
  await vi.advanceTimersByTimeAsync(5)
  for (const p of mocks.pending.filter((x) => x.match === match)) p.resolve()
  mocks.pending = mocks.pending.filter((x) => x.match !== match)
  await vi.advanceTimersByTimeAsync(5)
}

/** Replay compose up/stop calls and report whether `service` is running at the end. */
function runningAtEnd(service: string): boolean {
  let running = false
  for (const c of mocks.calls) {
    const words = c.split(' ')
    if (words[0] === 'up' && words.includes(service)) running = true
    if (words[0] === 'stop' && words.includes(service)) running = false
  }
  return running
}

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending = []
})

afterEach(async () => {
  for (const p of mocks.pending.splice(0)) p.resolve()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('attack: opening Studio while an enable is still downloading', () => {
  it('the services-API enable still succeeds', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/gs-a', groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      (e: unknown) => `rejected: ${(e as Error).message}`
    )
    await vi.advanceTimersByTimeAsync(5)

    // Studio root load: stored set (core) + dashboard. Studio images are warm here.
    const studio = applyServiceGroups({
      projectDir: '/p/gs-a',
      groups: ['core', 'dashboard'],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
    })
    studio.catch(() => undefined)
    await release('studio')
    await studio.catch(() => undefined)

    await release('storage')
    expect(await outcome).toBe('resolved')
  })

  it('storage is running at the end, as the user asked', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/gs-b', groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    const studio = applyServiceGroups({
      projectDir: '/p/gs-b',
      groups: ['core', 'dashboard'],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
    })
    studio.catch(() => undefined)
    await release('studio')
    await studio.catch(() => undefined)
    await release('storage')
    await enable.catch(() => undefined)
    expect(runningAtEnd('storage')).toBe(true)
  })

  it('control: a services-API change still wins over a Studio call that is waiting for its download', async () => {
    // Studio load reads the stored set (core, storage) and waits for a cold studio image.
    const studio = applyServiceGroups({
      projectDir: '/p/gs-c',
      groups: ['core', 'storage', 'dashboard'],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
    })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    await release('storage')

    // Meanwhile the user disables storage through the services API.
    await applyServiceGroups({ projectDir: '/p/gs-c', groups: ['core'] })

    // The Studio call must not start storage again after the user's "off".
    await release('studio')
    await studio.catch(() => undefined)
    expect(runningAtEnd('storage')).toBe(false)
  })
})
