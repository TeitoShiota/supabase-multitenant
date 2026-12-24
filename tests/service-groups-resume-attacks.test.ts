import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 6): what a finished pause leaves behind.
 *
 * A Studio load that joins a pause or delete is refused ("the project is being paused or deleted").
 * "Joins" means: some call on the project is still active. A stale enable that is still waiting in
 * its image download stays active for up to SMT_PULL_TIMEOUT_MS after the pause has finished, so the
 * pause keeps owning the project the whole time. If the user resumes the project meanwhile and opens
 * Studio, the dashboard is refused for as long as the stale download runs, although nothing is being
 * paused or deleted any more.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<() => void>,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: {
      findUnique: async () => ({ id: 'p1', slug: 'acme' }),
      update: async () => ({}),
    },
  },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getProjectsBasePath: () => '/p/resume',
}))

const fakeExec = vi.hoisted(() => () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push(args)
    if (args.startsWith('config')) {
      return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\nstudio\nmeta\n', stderr: '' }
    }
    // storage is a cold ~1.2 GB download; everything else is present.
    if (args.startsWith('pull') && args.split(' ').includes('storage')) {
      await new Promise<void>((resolve) => mocks.pending.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return exec
})

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  exec: fakeExec(),
}))
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  exec: fakeExec(),
}))

import {
  STUDIO_PULL_WAIT_MS,
  applyServiceGroups,
  generationStateSize,
} from '@/lib/service-groups'
import { pauseProject, resumeProject } from '@/lib/project'

const DIR = '/p/resume/acme/docker'

const studio = () =>
  applyServiceGroups({
    projectDir: DIR,
    groups: ['core', 'dashboard'],
    pullWaitMs: STUDIO_PULL_WAIT_MS,
    supersede: false,
  })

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

describe('attack: Studio after a pause and a resume, while a stale enable still downloads', () => {
  it('opens Studio once the pause is over, instead of refusing it for the whole download', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)

    expect((await pauseProject('p1')).success).toBe(true)
    expect((await resumeProject('p1')).success).toBe(true)

    // Well past any settle window, still well inside the 15 min download.
    await vi.advanceTimersByTimeAsync(60 * 1000)
    const before = mocks.calls.length
    await expect(studio()).resolves.toBeDefined()
    const ups = mocks.calls.slice(before).filter((c) => c.startsWith('up '))
    expect(ups.some((c) => c.split(' ').includes('studio'))).toBe(true)
    // ...and it does not start the storage the stale enable wanted.
    expect(ups.some((c) => c.split(' ').includes('storage'))).toBe(false)
  })

  it('the stale enable is still refused and starts nothing when its download ends', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      (e: unknown) => (e as Error).message
    )
    await vi.advanceTimersByTimeAsync(5)
    expect((await pauseProject('p1')).success).toBe(true)
    await vi.advanceTimersByTimeAsync(60 * 1000)
    await studio().catch(() => undefined)

    const before = mocks.calls.length
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    expect(await outcome).toMatch(/replaced by a newer change/)
    const ups = mocks.calls.slice(before).filter((c) => c.startsWith('up '))
    expect(ups.some((c) => c.split(' ').includes('storage'))).toBe(false)
  })

  it('control: no state is left behind once everything has ended', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    await pauseProject('p1')
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(60 * 1000)
    expect(generationStateSize()).toBe(0)
  })
})

describe('attack: a Studio guest of a downloading enable', () => {
  it('starts only the dashboard (plus core), never stops anything, and the enable still lands', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)

    // Stored set is still the old one (realtime on): Studio must not start realtime, which the
    // enable in flight is turning off, nor stop anything.
    const before = mocks.calls.length
    await applyServiceGroups({
      projectDir: DIR,
      groups: ['core', 'realtime', 'dashboard'],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
      supersede: false,
    })
    const guest = mocks.calls.slice(before)
    expect(guest.filter((c) => c.startsWith('stop '))).toEqual([])
    const guestUps = guest.filter((c) => c.startsWith('up ')).flatMap((c) => c.split(' '))
    expect(guestUps).toContain('studio')
    expect(guestUps).not.toContain('realtime')
    expect(guestUps).not.toContain('storage')

    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await expect(enable).resolves.toMatchObject({ started: expect.arrayContaining(['storage']) })
  })
})
