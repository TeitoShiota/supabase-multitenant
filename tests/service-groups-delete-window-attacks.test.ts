import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 7): a delete is not over when `docker compose down` returns.
 *
 * deleteProject runs `compose down --volumes` inside runExclusiveChange, then removes the project
 * folder, the router files and the database row. A finished exclusive change is now "released"
 * the moment its command returns, so a Studio call in that window acts like a normal change. An
 * open Studio tab hits it at once: after `down` the gateway answers 502/503 for every request, and
 * the route's self-heal path calls applyServiceGroups. Its `up -d` then recreates the tenant's
 * containers (with fresh, empty volumes) while the folder is being removed and the row deleted,
 * leaving containers behind that belong to no project.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  holdRm: [] as Array<() => void>,
  pending: [] as Array<() => void>,
  rows: 0,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))
// The optional external database endpoint talks to real docker; these tests are about the project lock.
vi.mock('@/lib/external-db-apply', () => ({
  registerTenantOnPooler: async () => ({ status: 'disabled' }),
  unregisterTenantFromPooler: async () => ({ status: 'disabled' }),
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: {
      findUnique: async () => ({ id: 'p1', slug: 'acme' }),
      update: async () => ({}),
      delete: async () => {
        mocks.rows += 1
        return {}
      },
    },
    projectEnvVar: { deleteMany: async () => ({ count: 0 }) },
  },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getProjectsBasePath: () => '/p/delwin',
}))
vi.mock('@/lib/tenant-provisioning', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/tenant-provisioning')>()),
  projectEnvMap: async () => ({}),
  removeTenantRouterFile: async () => true,
  unregisterTenantFromGateway: async () => ({}),
}))
vi.mock('@/lib/traefik', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/traefik')>()),
  removeProjectTraefikConfig: async () => undefined,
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
    // Removing a tenant folder (database files included) takes a while.
    if (args.startsWith('rm -rf')) {
      await new Promise<void>((resolve) => mocks.holdRm.push(resolve))
    }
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
import { deleteProject } from '@/lib/project'

const DIR = '/p/delwin/acme/docker'

const studio = () =>
  applyServiceGroups({
    projectDir: DIR,
    groups: ['core', 'dashboard'],
    pullWaitMs: STUDIO_PULL_WAIT_MS,
    supersede: false,
  })

const upsAfter = (index: number) => mocks.calls.slice(index).filter((c) => c.startsWith('up '))

/** Start a delete and return once `compose down` has run and the folder removal is in progress. */
async function deleteUntilFolderRemoval(): Promise<{ done: ReturnType<typeof deleteProject> }> {
  const done = deleteProject('p1')
  for (let i = 0; i < 50 && mocks.holdRm.length === 0; i++) await vi.advanceTimersByTimeAsync(1)
  expect(mocks.calls.some((c) => c.startsWith('down'))).toBe(true)
  expect(mocks.holdRm.length).toBe(1)
  return { done }
}

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.holdRm.length = 0
  mocks.pending.length = 0
  mocks.rows = 0
})

afterEach(async () => {
  for (const r of mocks.holdRm.splice(0)) r()
  for (const r of mocks.pending.splice(0)) r()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('attack: Studio while a delete is still removing the project', () => {
  it('does not recreate the containers after `down -v` while the folder is being removed', async () => {
    const { done } = await deleteUntilFolderRemoval()
    const at = mocks.calls.length

    // The open Studio tab's next request: the gateway has no upstream any more, the route self-heals.
    await studio().catch(() => undefined)
    expect(upsAfter(at)).toEqual([])

    for (const r of mocks.holdRm.splice(0)) r()
    expect((await done).success).toBe(true)
    expect(mocks.rows).toBe(1)
  })

  it('does not recreate them from a Studio call that arrives a few seconds into the removal', async () => {
    const { done } = await deleteUntilFolderRemoval()
    await vi.advanceTimersByTimeAsync(3000)
    const at = mocks.calls.length
    await studio().catch(() => undefined)
    expect(upsAfter(at)).toEqual([])
    for (const r of mocks.holdRm.splice(0)) r()
    await done
  })

  it('does not recreate them from a services change sent while the delete is still running', async () => {
    // A second admin (or a double-submitted form) enables the dashboard on the project being deleted. The
    // row still exists until the delete's last step, so the services API accepts it.
    const { done } = await deleteUntilFolderRemoval()
    const at = mocks.calls.length
    await applyServiceGroups({ projectDir: DIR, groups: ['core', 'dashboard'] }).catch(() => undefined)
    expect(upsAfter(at)).toEqual([])
    for (const r of mocks.holdRm.splice(0)) r()
    await done
  })

  it('control: a stale enable is refused by the delete and starts nothing', async () => {
    const enable = applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      (e: unknown) => (e as Error).message
    )
    await vi.advanceTimersByTimeAsync(5)
    const { done } = await deleteUntilFolderRemoval()
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    const at = mocks.calls.length
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    expect(await outcome).toMatch(/replaced by a newer change/)
    expect(upsAfter(at)).toEqual([])
  })

  it('control: no state is left behind once the delete has finished', async () => {
    const { done } = await deleteUntilFolderRemoval()
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    await vi.advanceTimersByTimeAsync(5)
    expect(generationStateSize()).toBe(0)
  })
})
