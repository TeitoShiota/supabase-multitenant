import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack case (round 4): pause the project while an enable is still downloading.
 *
 * Before the pull/up split, `up -d` (pull included) gave up after 120 s. Now an enable can wait in
 * the download for SMT_PULL_TIMEOUT_MS (15 min, longer when joined). If the user pauses the project
 * meanwhile, the pause's `docker compose stop` finishes at once, the project is marked paused, and
 * minutes later the stale enable runs `up -d storage`, which also starts db/auth/rest through
 * depends_on. A paused project must stay stopped.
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
  getProjectsBasePath: () => '/p/pause',
}))

const fakeExec = vi.hoisted(() => () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push(args)
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nstorage\nimgproxy\n', stderr: '' }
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

import { applyServiceGroups } from '@/lib/service-groups'
import { pauseProject } from '@/lib/project'

/** Replay compose up/stop calls; a bare `stop` stops everything. */
function anythingRunningAtEnd(): boolean {
  const running = new Set<string>()
  for (const c of mocks.calls) {
    const [verb, ...rest] = c.split(' ')
    const services = rest.filter((w) => !w.startsWith('-'))
    if (verb === 'up') services.forEach((s) => running.add(s))
    if (verb === 'stop') {
      if (services.length === 0) running.clear()
      else services.forEach((s) => running.delete(s))
    }
  }
  return running.size > 0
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

describe('attack: pause while an enable is still downloading', () => {
  it('the project stays stopped after the download finishes', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/pause/acme/docker', groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)

    const paused = await pauseProject('p1')
    expect(paused.success).toBe(true)

    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await enable.catch(() => undefined)

    expect(anythingRunningAtEnd()).toBe(false)
  })

  it('control: an enable that finished before the pause is stopped by it', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/pause/acme/docker', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await enable
    await pauseProject('p1')
    expect(anythingRunningAtEnd()).toBe(false)
  })
})
