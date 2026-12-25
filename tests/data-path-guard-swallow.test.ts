// Round 11, finding 3: a refusal by the data-path guard (DataPathError) must stop every caller that
// would otherwise carry on after a compose error and destroy state. One test per call site.
//
// Coverage inventory: every call that reaches `composeEnv()` (and so can be refused), and what it
// does with the refusal.
//   project.ts  rollbackFailedCreate ...... compose down   -> keeps folder, network, router, row; reports it
//   project.ts  createProject ............. via rollback   -> same, and the user still sees the original error
//   project.ts  deployProject pull ........ was swallowed  -> refusal aborts the deploy, nothing started
//   project.ts  deployProject up -d ....... propagates     -> deploy fails with the guard's message
//   project.ts  deployProject ps .......... was swallowed  -> refusal aborts (never "may have succeeded")
//   project.ts  pauseProject stop ......... propagates     -> status stays active
//   project.ts  resumeProject start ....... was swallowed  -> no `up -d` fallback, status stays paused
//   project.ts  resumeProject up -d ....... propagates     -> status stays paused
//   project.ts  deleteProject down ........ rethrown       -> (data-path-guard-launchers.test.ts, inside runExclusiveChange)
//   service-groups.ts compose() ........... was wrapped    -> DataPathError keeps its type (config, pull, up, stop, recreate)
//   Non-destructive callers (they only report or log; nothing is removed after the refusal) and why:
//     idle reaper -> logs per project and tries the next; studio gateway self-heal -> logs, serves 502;
//     services route -> HTTP 500 with the message and the stored service set unchanged;
//     studio-names/auth-provider/ai-settings/key rotation -> recreateServices rejects with the DataPathError.
import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  refuse: { on: new Set<number>(), all: false },
  composeCalls: 0,
  exec: [] as string[],
  execFails: ((): boolean => false) as (cmd: string) => boolean,
  actualExec: null as unknown as typeof import('child_process').exec,
  fakeExec: (cmd: string, ...rest: unknown[]) => {
      // the template copy is part of what createProject does: run it for real
      if (cmd.startsWith('cp ')) return (mocks.actualExec as unknown as (c: string, cb: unknown) => void)(cmd, rest[rest.length - 1])
      mocks.exec.push(cmd)
      const cb = rest[rest.length - 1] as (e: Error | null, r?: unknown) => void
      cb(mocks.execFails(cmd) ? new Error(`failed: ${cmd}`) : null, { stdout: '', stderr: '' })
  },
  projectUpdate: vi.fn(),
  projectDelete: vi.fn(),
  projectFind: vi.fn(),
  projectCreate: vi.fn(),
  allocateSlot: vi.fn(),
  removeRouter: vi.fn(),
  dirs: { projects: '', core: '' },
}))

vi.mock('@/lib/compose-env', () => ({
  composeEnv: async () => {
    mocks.composeCalls += 1
    if (mocks.refuse.all || mocks.refuse.on.has(mocks.composeCalls)) {
      const { DataPathError } = await import('@/lib/data-path-guard')
      throw new DataPathError('DATA_PATH /srv/smt is not visible to the host Docker daemon at the same path')
    }
    return {}
  },
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind, update: mocks.projectUpdate, delete: mocks.projectDelete, create: mocks.projectCreate },
    projectEnvVar: { create: vi.fn(), upsert: vi.fn(), deleteMany: vi.fn(), updateMany: vi.fn() },
    organization: { findUnique: vi.fn(async () => null) },
  },
}))
vi.mock('@/lib/core-seed', () => ({ ensureCoreSeeded: vi.fn(async () => undefined) }))
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getProjectsBasePath: () => mocks.dirs.projects,
  getCoreBasePath: () => mocks.dirs.core,
}))
vi.mock('@/lib/tenant-provisioning', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/tenant-provisioning')>()),
  allocateSlotForNewProject: mocks.allocateSlot,
  removeTenantRouterFile: mocks.removeRouter,
  writeTenantRouterFile: vi.fn(async () => '/dyn/r.yml'),
  projectEnvMap: async () => ({}),
}))
vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>()
  mocks.actualExec = actual.exec
  return { ...actual, exec: mocks.fakeExec }
})
import { createProject, deployProject, pauseProject, resumeProject, rollbackFailedCreate } from '@/lib/project'
import { DataPathError } from '@/lib/data-path-guard'
import { applyServiceGroups, composeServicesPresent, recreateServices, stopServices } from '@/lib/service-groups'

const TEMPLATE = [
  'services:',
  '  api-gw:',
  '    container_name: supabase-envoy',
  '  auth:',
  '    container_name: supabase-auth',
  '  rest:',
  '    container_name: supabase-rest',
  '  realtime:',
  '    container_name: realtime-dev.supabase-realtime',
  '  storage:',
  '    container_name: supabase-storage',
  '  functions:',
  '    container_name: supabase-edge-functions',
  '  imgproxy:',
  '    container_name: supabase-imgproxy',
  '  meta:',
  '    container_name: supabase-meta',
  '  studio:',
  '    container_name: supabase-studio',
  '  db:',
  '    container_name: supabase-db',
  '  supavisor:',
  '    container_name: supabase-pooler',
  'volumes:',
  '  db-config:',
  'networks:',
  '  default:',
  '',
].join('\n')

let tmp: string
const SLUG = 'acme-1'
const folder = () => path.join(mocks.dirs.projects, SLUG)
const dockerCalls = (needle: string) => mocks.exec.filter((c) => c.startsWith('docker compose') && c.includes(needle))

beforeEach(async () => {
  tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-callsites-'))
  mocks.dirs.projects = path.join(tmp, 'projects')
  mocks.dirs.core = path.join(tmp, 'core')
  await fsp.mkdir(path.join(folder(), 'docker'), { recursive: true })
  await fsp.writeFile(path.join(folder(), 'docker', 'docker-compose.yml'), 'services: {}\n')
  mocks.refuse.on = new Set()
  mocks.refuse.all = false
  mocks.composeCalls = 0
  mocks.exec.length = 0
  mocks.execFails = () => false
  for (const m of [mocks.projectUpdate, mocks.projectDelete, mocks.projectFind, mocks.projectCreate, mocks.allocateSlot, mocks.removeRouter]) m.mockReset()
  mocks.projectFind.mockResolvedValue({ id: 'p1', slug: SLUG })
  mocks.projectUpdate.mockResolvedValue({})
  mocks.projectDelete.mockResolvedValue({})
  mocks.removeRouter.mockResolvedValue(true)
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  vi.spyOn(console, 'log').mockImplementation(() => undefined)
})
afterEach(async () => {
  vi.restoreAllMocks()
  await fsp.rm(tmp, { recursive: true, force: true })
})

describe('a refused rollback keeps what it could not stop', () => {
  it('rollbackFailedCreate: folder, router file and row stay, no network rm, the step is reported', async () => {
    mocks.refuse.all = true
    const failed = await rollbackFailedCreate({ id: 'p1', slug: SLUG, projectDir: folder() })
    expect(failed).toContain('compose down')
    expect(await fsp.readdir(mocks.dirs.projects)).toEqual([SLUG])
    expect(mocks.projectDelete).not.toHaveBeenCalled()
    expect(mocks.removeRouter).not.toHaveBeenCalled()
    expect(dockerCalls('network rm').concat(mocks.exec.filter((c) => c.includes('network rm')))).toEqual([])
  })

  it('control: an ordinary compose failure still gets the full cleanup', async () => {
    const failed = await rollbackFailedCreate({ id: 'p1', slug: SLUG, projectDir: folder() })
    expect(failed).toEqual([])
    expect(await fsp.readdir(mocks.dirs.projects)).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
  })

  it('createProject: the refusal inside its rollback keeps the folder and the row, and the user still sees the original error', async () => {
    mocks.refuse.all = true
    mocks.projectCreate.mockImplementation(async ({ data }) => ({ id: 'p1', ...data }))
    mocks.allocateSlot.mockRejectedValue(new Error('no free gateway slot'))
    await fsp.mkdir(path.join(mocks.dirs.core, 'docker'), { recursive: true })
    await fsp.writeFile(path.join(mocks.dirs.core, 'docker', 'docker-compose.yml'), TEMPLATE)
    const result = await createProject('Acme', 'user-1')
    expect(result).toEqual({ success: false, error: 'no free gateway slot' })
    expect((await fsp.readdir(mocks.dirs.projects)).length).toBeGreaterThan(1) // the seeded folder plus the new one, both kept
    expect(mocks.projectDelete).not.toHaveBeenCalled()
  })
})

describe('deployProject: a refusal at any compose step aborts and starts nothing more', () => {
  const refusedMessage = /not visible to the host Docker daemon/

  it('pull (was swallowed as "will use cached images"): the deploy fails, no `up` follows', async () => {
    mocks.refuse.on = new Set([1])
    const r = await deployProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(refusedMessage)
    expect(dockerCalls('up -d')).toEqual([])
  })

  it('up -d: the deploy fails with the guard message', async () => {
    mocks.refuse.on = new Set([2])
    const r = await deployProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(refusedMessage)
    expect(dockerCalls('up -d')).toEqual([])
    expect(mocks.projectUpdate).not.toHaveBeenCalled()
  })

  it('ps (was swallowed as "deployment may have succeeded"): the deploy fails, the project is not marked active', async () => {
    mocks.refuse.on = new Set([3])
    const r = await deployProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(refusedMessage)
    expect(mocks.projectUpdate).not.toHaveBeenCalled()
  })
})

describe('pause and resume', () => {
  it('pauseProject: refused, the project stays active', async () => {
    mocks.refuse.all = true
    const r = await pauseProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(/not visible/)
    expect(mocks.projectUpdate).not.toHaveBeenCalled()
  })

  it('resumeProject start (was swallowed into an `up -d` fallback): refused, no fallback, status stays paused', async () => {
    mocks.refuse.on = new Set([1])
    const r = await resumeProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(/not visible/)
    expect(mocks.composeCalls).toBe(1)
    expect(dockerCalls('up -d')).toEqual([])
    expect(mocks.projectUpdate).not.toHaveBeenCalled()
  })

  it('resumeProject up -d fallback: refused, status stays paused', async () => {
    // `start` fails for an ordinary reason (container removed), then the fallback is refused.
    mocks.refuse.on = new Set([2])
    mocks.execFails = (cmd) => cmd.includes('compose start')
    const r = await resumeProject('p1')
    expect(r.success).toBe(false)
    expect(r.error).toMatch(/not visible/)
    expect(mocks.projectUpdate).not.toHaveBeenCalled()
  })
})

describe('service-groups: the refusal keeps its type through compose()', () => {
  const dir = () => path.join(folder(), 'docker')
  beforeEach(() => {
    mocks.refuse.all = true
  })

  it('composeServicesPresent (config --services)', async () => {
    await expect(composeServicesPresent(dir())).rejects.toBeInstanceOf(DataPathError)
  })

  it('applyServiceGroups (pull, up, stop)', async () => {
    await expect(applyServiceGroups({ projectDir: dir(), groups: ['core', 'storage'] })).rejects.toBeInstanceOf(DataPathError)
  })

  it('stopServices (the idle reaper)', async () => {
    await expect(stopServices(dir(), ['studio'])).rejects.toBeInstanceOf(DataPathError)
  })

  it('recreateServices (key rotation, auth, ai settings, studio names)', async () => {
    await expect(recreateServices(dir(), ['auth'])).rejects.toBeInstanceOf(DataPathError)
  })
})
