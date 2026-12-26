import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Class sweep (round 8): a delete is not over when `docker compose down` returns.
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
      return {
        stdout: 'db\nauth\nrest\nstorage\nimgproxy\nstudio\nmeta\n',
        stderr: '',
      }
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
  recreateServices,
  runUnlessDeleting,
} from '@/lib/service-groups'
import { deleteProject, pauseProject, resumeProject } from '@/lib/project'

const DIR = '/p/delwin/acme/docker'

/**
 * Class: lifecycle state x event. A delete owns the project from its first command to its last
 * step (folder removed, row deleted). Every other call that could start or stop containers during
 * that time must be refused and run no compose command. Rows: the state; columns: the events below.
 */
type Event = { name: string; run: () => Promise<unknown> }
const events: Event[] = [
  {
    name: 'Studio load (stored set + dashboard)',
    run: () =>
      applyServiceGroups({
        projectDir: DIR,
        groups: ['core', 'dashboard'],
        pullWaitMs: STUDIO_PULL_WAIT_MS,
        supersede: false,
      }),
  },
  {
    name: 'enable storage',
    run: () => applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] }),
  },
  {
    name: 'disable to core only',
    run: () => applyServiceGroups({ projectDir: DIR, groups: ['core'] }),
  },
  {
    name: 'same set twice (retry)',
    run: () => applyServiceGroups({ projectDir: DIR, groups: ['core', 'dashboard'] }),
  },
  { name: 'pause', run: () => pauseProject('p1') },
  { name: 'resume', run: () => resumeProject('p1') },
  {
    name: 'redeploy guard',
    run: () => runUnlessDeleting(DIR, async () => mocks.calls.push('up -d redeploy')),
  },
  { name: 'second delete', run: () => deleteProject('p1') },
  {
    name: 'key rotation recreate',
    run: () => recreateServices(DIR, ['auth', 'rest', 'storage', 'studio']),
  },
  { name: 'studio-name backfill recreate', run: () => recreateServices(DIR, ['studio']) },
]

const composeAfter = (index: number) =>
  mocks.calls
    .slice(index)
    .filter((c) => /^(up|start|stop|down|pull|restart) /.test(c) || c === 'start')

async function startDelete() {
  const done = deleteProject('p1')
  for (let i = 0; i < 50 && mocks.holdRm.length === 0; i++) await vi.advanceTimersByTimeAsync(1)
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

describe('class: every event against a delete that is removing the folder', () => {
  for (const ev of events) {
    it(`${ev.name}: runs no compose command and the delete still finishes`, async () => {
      const { done } = await startDelete()
      const at = mocks.calls.length
      await ev.run().catch(() => undefined)
      expect(composeAfter(at)).toEqual([])
      for (const r of mocks.holdRm.splice(0)) r()
      expect((await done).success).toBe(true)
      expect(mocks.rows).toBe(1)
    })
  }

  it('a refused call says why (ServiceGroupError), it does not hang', async () => {
    const { done } = await startDelete()
    await expect(
      applyServiceGroups({ projectDir: DIR, groups: ['core', 'storage'] })
    ).rejects.toThrow(/being (paused or )?deleted/)
    await expect(pauseProject('p1')).resolves.toMatchObject({ success: false })
    for (const r of mocks.holdRm.splice(0)) r()
    await done
  })
})

describe('class: delete lifecycle edges', () => {
  it('a stale enable still downloading when the delete starts is refused and starts nothing', async () => {
    const enable = applyServiceGroups({
      projectDir: DIR,
      groups: ['core', 'storage'],
    })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    const { done } = await startDelete()
    const at = mocks.calls.length
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(50)
    // the enable queues behind the delete's lock; it must be refused once it gets its turn
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    await expect(enable).rejects.toThrow()
    expect(composeAfter(at)).toEqual([])
  })

  it('a recreate queued before a delete starts is refused when it gets its turn', async () => {
    // Something holds the project lock; the recreate queues behind it; the delete starts after.
    const holder = runUnlessDeleting(
      DIR,
      () => new Promise<void>((resolve) => mocks.pending.push(resolve))
    )
    const at = mocks.calls.length
    const refused = expect(recreateServices(DIR, ['auth', 'rest'])).rejects.toThrow(/being deleted/)
    await vi.advanceTimersByTimeAsync(5)
    const done = deleteProject('p1')
    await vi.advanceTimersByTimeAsync(5)
    for (const r of mocks.pending.splice(0)) r()
    await holder
    for (let i = 0; i < 50 && mocks.holdRm.length === 0; i++) await vi.advanceTimersByTimeAsync(1)
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    await refused
    expect(composeAfter(at).filter((c) => c.startsWith('up '))).toEqual([])
  })

  it('a recreate queued behind a delete that waits for the project lock is refused and runs no up', async () => {
    // Something else holds the project lock; the delete queues behind it; the recreate arrives next
    // and queues behind the delete.
    const holder = runUnlessDeleting(
      DIR,
      () => new Promise<void>((resolve) => mocks.pending.push(resolve))
    )
    const done = deleteProject('p1')
    await vi.advanceTimersByTimeAsync(5)
    const at = mocks.calls.length
    const refused = expect(recreateServices(DIR, ['auth', 'rest'])).rejects.toThrow(/being deleted/)
    for (const r of mocks.pending.splice(0)) r()
    await holder
    for (let i = 0; i < 50 && mocks.holdRm.length === 0; i++) await vi.advanceTimersByTimeAsync(1)
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    await refused
    expect(composeAfter(at).filter((c) => c.startsWith('up '))).toEqual([])
  })

  it('a recreate refused during a delete says why and works again once the delete ended', async () => {
    const { done } = await startDelete()
    await expect(recreateServices(DIR, ['studio'])).rejects.toThrow(/being deleted/)
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    expect(generationStateSize()).toBe(0)
    // nothing is held any more: a recreate runs, naming only the services asked for, with --no-deps
    const at = mocks.calls.length
    expect(await recreateServices(DIR, ['studio'])).toEqual(['studio'])
    expect(mocks.calls.slice(at)).toContain('up -d --no-deps studio')
  })

  it('releases the project when the delete ends, also when its last step fails', async () => {
    const { done } = await startDelete()
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    expect(generationStateSize()).toBe(0)
    // nothing is held any more: a guarded start runs
    await runUnlessDeleting(DIR, async () => mocks.calls.push('up -d after'))
    expect(mocks.calls).toContain('up -d after')
    const at = mocks.calls.length
    await applyServiceGroups({
      projectDir: DIR,
      groups: ['core', 'dashboard'],
    })
    expect(mocks.calls.slice(at).some((c) => c.startsWith('up '))).toBe(true)
  })

  it('a refused exclusive call leaves no hold or generation behind', async () => {
    const { done } = await startDelete()
    await pauseProject('p1')
    await pauseProject('p1')
    for (const r of mocks.holdRm.splice(0)) r()
    await done
    expect(generationStateSize()).toBe(0)
    const at = mocks.calls.length
    expect((await pauseProject('p1')).success).toBe(true)
    expect(mocks.calls.slice(at).some((c) => c.startsWith('stop'))).toBe(true)
  })

  it('a different project is not held back by the delete', async () => {
    const { done } = await startDelete()
    const at = mocks.calls.length
    await applyServiceGroups({
      projectDir: '/p/delwin/other/docker',
      groups: ['core', 'dashboard'],
    })
    expect(mocks.calls.slice(at).some((c) => c.startsWith('up '))).toBe(true)
    for (const r of mocks.holdRm.splice(0)) r()
    await done
  })
})
