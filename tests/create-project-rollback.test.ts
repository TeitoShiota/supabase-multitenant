import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  ensureCoreSeeded: vi.fn(),
  projectCreate: vi.fn(),
  projectDelete: vi.fn(),
  envVarCreate: vi.fn(),
  exec: vi.fn(),
  actualExec: null as unknown as typeof import('child_process').exec,
  writeSecretFile: vi.fn(),
  allocateSlot: vi.fn(),
  removeRouter: vi.fn(),
  writeRouter: vi.fn(),
  dirs: { core: '', projects: '' },
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { create: mocks.projectCreate, delete: mocks.projectDelete },
    projectEnvVar: { create: mocks.envVarCreate },
    organization: { findUnique: vi.fn(async () => null) },
  },
}))
vi.mock('@/lib/core-seed', () => ({ ensureCoreSeeded: mocks.ensureCoreSeeded }))
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getCoreBasePath: () => mocks.dirs.core,
  getProjectsBasePath: () => mocks.dirs.projects,
}))
vi.mock('@/lib/secret-file', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/secret-file')>()
  mocks.writeSecretFile.mockImplementation(actual.writeSecretFile)
  return { ...actual, writeSecretFile: mocks.writeSecretFile }
})
vi.mock('@/lib/tenant-provisioning', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/tenant-provisioning')>()),
  allocateSlotForNewProject: mocks.allocateSlot,
  removeTenantRouterFile: mocks.removeRouter,
  writeTenantRouterFile: mocks.writeRouter,
}))
vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>()
  mocks.actualExec = actual.exec
  return { ...actual, exec: mocks.exec }
})

import { createProject, rollbackFailedCreate } from '@/lib/project'
import { tenantSlot } from '@/lib/tenant-gateway'

const TEMPLATE = [
  'name: supabase',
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
let dockerCalls: string[]

const dockerCall = (needle: string) => dockerCalls.filter((c) => c.includes(needle))
const projectFolders = async () => fsp.readdir(mocks.dirs.projects)

beforeEach(async () => {
  tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-rollback-'))
  mocks.dirs.core = path.join(tmp, 'core')
  mocks.dirs.projects = path.join(tmp, 'projects')
  await fsp.mkdir(path.join(mocks.dirs.core, 'docker'), { recursive: true })
  await fsp.mkdir(mocks.dirs.projects, { recursive: true })
  await fsp.writeFile(path.join(mocks.dirs.core, 'docker', 'docker-compose.yml'), TEMPLATE)

  dockerCalls = []
  process.env.AUTH_URL = 'https://panel.example.test'
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  vi.spyOn(console, 'log').mockImplementation(() => undefined)
  vi.spyOn(console, 'warn').mockImplementation(() => undefined)

  mocks.ensureCoreSeeded.mockReset().mockResolvedValue(undefined)
  mocks.projectCreate.mockReset().mockImplementation(async ({ data }) => ({ id: 'p1', ...data }))
  mocks.projectDelete.mockReset().mockResolvedValue({})
  mocks.envVarCreate.mockReset().mockResolvedValue({})
  mocks.allocateSlot.mockReset().mockResolvedValue(tenantSlot(0))
  mocks.removeRouter.mockReset().mockResolvedValue(true)
  mocks.writeRouter.mockReset().mockResolvedValue('/dyn/router.yml')
  mocks.writeSecretFile.mockClear()
  // Real `cp` (the copy step is part of what is under test); docker commands are recorded only.
  mocks.exec.mockReset().mockImplementation((cmd: string, ...rest: unknown[]) => {
    const cb = rest[rest.length - 1] as (err: Error | null, out?: unknown) => void
    if (cmd.startsWith('docker ')) {
      dockerCalls.push(cmd)
      cb(null, { stdout: '', stderr: '' })
      return
    }
    ;(mocks.actualExec as unknown as (c: string, cb: (e: Error | null, o?: unknown) => void) => void)(cmd, cb)
  })
})

afterEach(async () => {
  vi.restoreAllMocks()
  await fsp.rm(tmp, { recursive: true, force: true })
})

describe('createProject rolls back a failed create', () => {
  it('a successful create leaves the project in place and runs no cleanup', async () => {
    const result = await createProject('Acme', 'user-1')

    expect(result.success).toBe(true)
    expect(await projectFolders()).toHaveLength(1)
    expect(mocks.projectDelete).not.toHaveBeenCalled()
    expect(dockerCalls).toEqual([])
  })

  it.each(['Ørestad', 'Æblehaven', 'Åbyhøj', '../x', '---', ''])(
    'a name that starts with a non-[a-z0-9] character (%j) creates a project',
    async (name) => {
      const result = await createProject(name, 'user-1')

      expect(result.success).toBe(true)
      const slug = mocks.projectCreate.mock.calls[0][0].data.slug as string
      expect(slug).toMatch(/^[a-z0-9][a-z0-9_-]*$/)
      expect(await projectFolders()).toEqual([slug])
      expect(mocks.projectDelete).not.toHaveBeenCalled()
    },
  )

  it('copy fails: no folder, no row, and the user sees the copy error', async () => {
    mocks.exec.mockImplementation((cmd: string, ...rest: unknown[]) => {
      const cb = rest[rest.length - 1] as (err: Error | null, out?: unknown) => void
      if (cmd.startsWith('cp ')) return cb(new Error("cp: can't stat core/docker"))
      dockerCalls.push(cmd)
      cb(null, { stdout: '', stderr: '' })
    })

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: "cp: can't stat core/docker" })
    expect(await projectFolders()).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledWith({ where: { id: 'p1' } })
    expect(dockerCall('network rm')).toHaveLength(1)
    expect(mocks.removeRouter).toHaveBeenCalledTimes(1)
  })

  it('compose rewrite fails (template has an unnamespaced container): cleanup runs', async () => {
    await fsp.writeFile(
      path.join(mocks.dirs.core, 'docker', 'docker-compose.yml'),
      TEMPLATE + '  rogue:\n    container_name: shared-name\n',
    )

    const result = await createProject('Acme', 'user-1')

    expect(result.success).toBe(false)
    expect(await projectFolders()).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
  })

  it('slot allocation fails after the folder exists: no folder, no row', async () => {
    mocks.allocateSlot.mockRejectedValue(new Error('no free gateway slot'))

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'no free gateway slot' })
    expect(await projectFolders()).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
  })

  it('env write fails: compose down -v --remove-orphans runs in the project dir, folder and row go', async () => {
    mocks.writeSecretFile.mockImplementation(async (file: string) => {
      if (file.endsWith(`${path.sep}.env`)) throw new Error('ENOSPC: no space left on device')
    })

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'ENOSPC: no space left on device' })
    expect(await projectFolders()).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
    const downs = dockerCall('down --volumes --remove-orphans')
    expect(downs).toHaveLength(1)
    // Scoped to this project, never to the compose file's own `name:`.
    expect(downs[0]).toMatch(/^docker compose --project-name=acme-\d+ down /)
    expect(dockerCall('network rm')).toHaveLength(1)
    const downOpts = mocks.exec.mock.calls.find((c) => String(c[0]).includes('down --volumes'))?.[1] as { cwd: string }
    expect(downOpts.cwd).toMatch(/projects\/acme-\d+\/docker$/)
    expect(mocks.removeRouter).toHaveBeenCalledTimes(1)
  })

  it('env row insert fails halfway: rolled back too', async () => {
    mocks.envVarCreate.mockRejectedValueOnce(new Error('db write failed'))

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'db write failed' })
    expect(await projectFolders()).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
  })

  it('a failing rollback is logged and never replaces the original error', async () => {
    mocks.writeSecretFile.mockImplementation(async (file: string) => {
      if (file.endsWith(`${path.sep}.env`)) throw new Error('original failure')
    })
    mocks.exec.mockImplementation((cmd: string, ...rest: unknown[]) => {
      const cb = rest[rest.length - 1] as (err: Error | null, out?: unknown) => void
      if (cmd.startsWith('docker ')) return cb(new Error('Cannot connect to the Docker daemon'))
      ;(mocks.actualExec as unknown as (c: string, cb: (e: Error | null, o?: unknown) => void) => void)(cmd, cb)
    })
    mocks.projectDelete.mockRejectedValue(new Error('row delete failed'))
    mocks.removeRouter.mockRejectedValue(new Error('router unlink failed'))

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'original failure' })
    // The folder step still ran although compose, network, router and row all failed.
    expect(await projectFolders()).toEqual([])
    expect(console.error).toHaveBeenCalledWith(expect.stringContaining('compose down failed'), expect.anything())
    expect(console.error).toHaveBeenCalledWith(expect.stringContaining('database row failed'), expect.anything())
  })

  it('a failed `project.create` (slug collision) rolls back nothing, so it cannot delete another project', async () => {
    mocks.projectCreate.mockRejectedValue(new Error('Unique constraint failed on slug'))

    const result = await createProject('Acme', 'user-1')

    expect(result.success).toBe(false)
    expect(mocks.projectDelete).not.toHaveBeenCalled()
    expect(dockerCalls).toEqual([])
    expect(mocks.removeRouter).not.toHaveBeenCalled()
  })

  it('a failure before the row exists (unknown service) touches nothing', async () => {
    const result = await createProject('Acme', 'user-1', '', { enabledServices: ['nope'] })

    expect(result.success).toBe(false)
    expect(mocks.projectCreate).not.toHaveBeenCalled()
    expect(mocks.projectDelete).not.toHaveBeenCalled()
  })

  it('does not touch a sibling project folder', async () => {
    const sibling = path.join(mocks.dirs.projects, 'other-1')
    await fsp.mkdir(path.join(sibling, 'docker'), { recursive: true })
    await fsp.writeFile(path.join(sibling, 'docker', '.env'), 'KEEP=1')
    mocks.allocateSlot.mockRejectedValue(new Error('boom'))

    await createProject('Acme', 'user-1')

    expect(await projectFolders()).toEqual(['other-1'])
    expect(await fsp.readFile(path.join(sibling, 'docker', '.env'), 'utf8')).toBe('KEEP=1')
  })

  it('a hostile project name cannot steer the rollback outside the projects directory', async () => {
    mocks.allocateSlot.mockRejectedValue(new Error('boom'))
    const victim = path.join(tmp, 'victim')
    await fsp.mkdir(victim)
    await fsp.writeFile(path.join(victim, 'keep'), 'x')

    for (const name of ['../victim', '..', '/etc', 'a/../../victim', 'æøå; rm -rf /', '\u0000x', 'x'.repeat(5000)]) {
      const result = await createProject(name, 'user-1')
      expect(result.success).toBe(false)
    }

    expect(await fsp.readFile(path.join(victim, 'keep'), 'utf8')).toBe('x')
    expect(await projectFolders()).toEqual([])
  })
})

describe('rollbackFailedCreate', () => {
  it('refuses a folder that is not <projects>/<slug>, but still drops the row', async () => {
    const victim = path.join(tmp, 'victim')
    await fsp.mkdir(victim)

    const failed = await rollbackFailedCreate({ id: 'p9', slug: 'victim', projectDir: victim })

    expect(failed).toContain('project folder')
    await expect(fsp.stat(victim)).resolves.toBeTruthy()
    expect(dockerCalls).toEqual([])
    expect(mocks.projectDelete).toHaveBeenCalledWith({ where: { id: 'p9' } })
  })

  it('refuses a slug with path or shell characters', async () => {
    const dir = path.join(mocks.dirs.projects, 'a b')
    await fsp.mkdir(dir)

    const failed = await rollbackFailedCreate({ id: 'p9', slug: 'a b', projectDir: dir })

    expect(failed).toContain('project folder')
    await expect(fsp.stat(dir)).resolves.toBeTruthy()
    expect(dockerCalls).toEqual([])
  })

  it('is idempotent: running it twice on a gone project reports no failure', async () => {
    const dir = path.join(mocks.dirs.projects, 'acme-1')
    await fsp.mkdir(dir)

    expect(await rollbackFailedCreate({ id: 'p1', slug: 'acme-1', projectDir: dir })).toEqual([])
    expect(await rollbackFailedCreate({ id: 'p1', slug: 'acme-1', projectDir: dir })).toEqual([])
  })

  it('treats "no such network" as already clean', async () => {
    const dir = path.join(mocks.dirs.projects, 'acme-1')
    await fsp.mkdir(dir)
    mocks.exec.mockImplementation((cmd: string, ...rest: unknown[]) => {
      const cb = rest[rest.length - 1] as (err: Error | null, out?: unknown) => void
      if (cmd.startsWith('docker network rm')) return cb(new Error('Error response from daemon: network acme-1_default not found'))
      cb(null, { stdout: '', stderr: '' })
    })

    expect(await rollbackFailedCreate({ id: 'p1', slug: 'acme-1', projectDir: dir })).toEqual([])
  })
})

// ---- Reviewer attack tests (smt-reviewer, SMT-15 round 1) ----
// The core template is copied verbatim and only gets `name: <slug>` when the rewritten compose is
// written back. A failure in between leaves a compose file whose project is `supabase`, and a
// rollback `docker compose down --volumes` from that folder then removes whatever stack on the host
// is called `supabase` (reproduced live: a foreign `supabase` container and volume were deleted).

/** Compose project a `docker compose` call acts on: `-p`/`--project-name`, else `name:` in cwd's file. */
async function effectiveComposeProject(cmd: string, cwd: string | undefined): Promise<string> {
  const flag = /(?:^|\s)(?:-p|--project-name)(?:\s+|=)(\S+)/.exec(cmd)
  if (flag) return flag[1].replace(/^['"]|['"]$/g, '')
  if (/COMPOSE_PROJECT_NAME=/.test(cmd)) return 'env-in-command'
  const file = await fsp.readFile(path.join(cwd ?? '.', 'docker-compose.yml'), 'utf8')
  return /^name:\s*(\S+)\s*$/m.exec(file)?.[1] ?? path.basename(cwd ?? '')
}

describe('reviewer attacks: the rollback only ever tears down this project', () => {
  let composeProjects: string[]
  let slugs: string[]

  beforeEach(() => {
    composeProjects = []
    slugs = []
    mocks.projectCreate.mockImplementation(async ({ data }) => {
      slugs.push(data.slug)
      return { id: 'p1', ...data }
    })
    mocks.exec.mockImplementation((cmd: string, ...rest: unknown[]) => {
      const cb = rest[rest.length - 1] as (err: Error | null, out?: unknown) => void
      const opts = (rest.length > 1 ? rest[0] : {}) as { cwd?: string; env?: NodeJS.ProcessEnv }
      if (cmd.startsWith('docker compose')) {
        const fromEnv = opts.env?.COMPOSE_PROJECT_NAME
        const done = (p: string) => {
          composeProjects.push(p)
          cb(null, { stdout: '', stderr: '' })
        }
        if (fromEnv && !/(?:^|\s)(?:-p|--project-name)(?:\s|=)/.test(cmd)) return done(fromEnv)
        effectiveComposeProject(cmd, opts.cwd).then(done, (e) => cb(e))
        return
      }
      if (cmd.startsWith('docker ')) {
        dockerCalls.push(cmd)
        return cb(null, { stdout: '', stderr: '' })
      }
      ;(mocks.actualExec as unknown as (c: string, cb: (e: Error | null, o?: unknown) => void) => void)(cmd, cb)
    })
  })

  const expectOnlyOwnProject = () => {
    expect(slugs).toHaveLength(1)
    for (const p of composeProjects) expect(p).toBe(slugs[0])
    expect(composeProjects).not.toContain('supabase')
  }

  it('slot allocation fails (raw template on disk): compose down never targets the `supabase` project', async () => {
    mocks.allocateSlot.mockRejectedValue(new Error('no free gateway slot'))

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'no free gateway slot' })
    expectOnlyOwnProject()
    expect(await projectFolders()).toEqual([])
  })

  it('AUTH_URL unset (base domain throws mid-rewrite): compose down never targets `supabase`', async () => {
    delete process.env.AUTH_URL
    const savedNextAuth = process.env.NEXTAUTH_URL
    delete process.env.NEXTAUTH_URL
    try {
      const result = await createProject('Acme', 'user-1')

      expect(result.success).toBe(false)
      expectOnlyOwnProject()
      expect(await projectFolders()).toEqual([])
    } finally {
      if (savedNextAuth !== undefined) process.env.NEXTAUTH_URL = savedNextAuth
    }
  })

  it.each(['Ørestad', 'Æblehaven', 'Åbyhøj', '-x', '../x', '.env'])(
    'a user-chosen name %j whose create fails after the copy cannot make the rollback tear down `supabase`',
    async (name) => {
      mocks.allocateSlot.mockRejectedValue(new Error('no free gateway slot'))

      const result = await createProject(name, 'user-1')

      expect(result.success).toBe(false)
      expectOnlyOwnProject()
      expect(await projectFolders()).toEqual([])
      expect(mocks.projectDelete).toHaveBeenCalledTimes(1)
    },
  )

  it('control: env write fails after the namespaced compose is written; down targets the slug', async () => {
    mocks.writeSecretFile.mockImplementation(async (file: string) => {
      if (file.endsWith(`${path.sep}.env`)) throw new Error('ENOSPC')
    })

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'ENOSPC' })
    expect(composeProjects.length).toBeGreaterThan(0)
    expectOnlyOwnProject()
  })
})
