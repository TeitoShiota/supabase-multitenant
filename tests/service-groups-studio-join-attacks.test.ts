import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 5): a Studio load that joins another change's generation.
 *
 * Studio calls (`supersede: false`) join the generation in flight so they cannot cancel an enable.
 * The joined call is then current for that generation, so the stale-change guard no longer stops
 * it. Two ways that undoes a change the user already got an answer for:
 *  - the change in flight is a pause or delete (runExclusiveChange): Studio's `up -d` runs right
 *    after `compose stop` / `compose down -v` and brings the project back;
 *  - the change in flight is a disable: Studio re-applies the stored set (which still holds the
 *    group being disabled) and its `up -d` starts that group again after the disable finished.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<{ match: string; resolve: () => void }>,
  cold: new Set<string>(),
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
    if (args.startsWith('pull')) {
      for (const match of mocks.cold) {
        if (args.split(' ').includes(match)) {
          await new Promise<void>((resolve) => mocks.pending.push({ match, resolve }))
          break
        }
      }
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups, runExclusiveChange, STUDIO_PULL_WAIT_MS } from '@/lib/service-groups'

function release(match: string): void {
  for (const p of mocks.pending.filter((x) => x.match === match)) p.resolve()
  mocks.pending = mocks.pending.filter((x) => x.match !== match)
}

function settle<T>(p: Promise<T>): Promise<string> {
  return p.then(
    () => 'resolved',
    (e: unknown) => `rejected: ${(e as Error).message}`
  )
}

function studio(projectDir: string, stored: string[]) {
  return applyServiceGroups({
    projectDir,
    groups: [...stored, 'dashboard'],
    pullWaitMs: STUDIO_PULL_WAIT_MS,
    supersede: false,
  })
}

const upsAfter = (index: number) =>
  mocks.calls.slice(index).filter((c) => c.startsWith('up '))

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
  mocks.cold.clear()
})

afterEach(async () => {
  for (const p of mocks.pending.splice(0)) p.resolve()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('attack: a Studio load joins a pause or delete', () => {
  for (const [name, cmd] of [
    ['delete', 'down --volumes --remove-orphans'],
    ['pause', 'stop'],
  ] as const) {
    it(`does not run up -d after the ${name} took the project down`, async () => {
      const dir = `/p/sj-${name}`
      mocks.cold.add('studio') // Studio's first open: its image is cold
      let finishExclusive!: () => void
      const exclusive = runExclusiveChange(dir, async () => {
        mocks.calls.push(cmd)
        await new Promise<void>((resolve) => (finishExclusive = resolve))
      })
      await vi.advanceTimersByTimeAsync(5)

      // A browser tab that was already on the project opens Studio while the pause/delete runs.
      const load = settle(studio(dir, ['core']))
      await vi.advanceTimersByTimeAsync(5)

      finishExclusive()
      await exclusive
      const downAt = mocks.calls.indexOf(cmd)
      release('studio')
      await vi.advanceTimersByTimeAsync(5)
      await load

      // The project was paused/deleted after the Studio request arrived; nothing may start it again.
      expect(upsAfter(downAt + 1)).toEqual([])
    })
  }
})

describe('attack: a Studio load joins a disable', () => {
  it('does not restart the group the disable just stopped', async () => {
    const dir = '/p/sj-disable'
    mocks.cold.add('studio')
    // The user disables storage. ENABLED_SERVICES still says core,storage until this returns.
    const disable = applyServiceGroups({ projectDir: dir, groups: ['core'] })
    await vi.advanceTimersByTimeAsync(1)
    // Studio opens meanwhile with the stored set (still holding storage).
    const load = settle(studio(dir, ['core', 'storage']))
    await vi.advanceTimersByTimeAsync(5)

    expect(await settle(disable)).toBe('resolved')
    const stoppedAt = mocks.calls.findIndex(
      (c) => c.startsWith('stop ') && c.split(' ').includes('storage')
    )
    expect(stoppedAt).toBeGreaterThan(-1)

    release('studio')
    await vi.advanceTimersByTimeAsync(5)
    await load

    // The route now stores ENABLED_SERVICES=core and answers 200: storage must stay stopped.
    const restarted = upsAfter(stoppedAt + 1).filter((c) => c.split(' ').includes('storage'))
    expect(restarted).toEqual([])
  })

  it('control: a Studio load that joins an enable still starts the dashboard', async () => {
    const dir = '/p/sj-enable'
    mocks.cold.add('storage')
    const enable = settle(applyServiceGroups({ projectDir: dir, groups: ['core', 'storage'] }))
    await vi.advanceTimersByTimeAsync(1)
    const load = settle(studio(dir, ['core']))
    await vi.advanceTimersByTimeAsync(5)
    release('storage')
    await vi.advanceTimersByTimeAsync(5)

    expect(await enable).toBe('resolved')
    expect(await load).toBe('resolved')
    const ups = mocks.calls.filter((c) => c.startsWith('up '))
    expect(ups.some((c) => c.split(' ').includes('studio'))).toBe(true)
    expect(ups.some((c) => c.split(' ').includes('storage'))).toBe(true)
    expect(mocks.calls.some((c) => c.startsWith('stop ') && c.includes('storage'))).toBe(false)
  })
})
