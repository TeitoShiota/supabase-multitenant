import { promises as fs } from 'fs'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  base: '',
  calls: [] as string[][],
  behave: (args: string[]): { code: number; stdout?: string; stderr?: string } => (args ? { code: 0 } : { code: 0 }),
  rows: new Map<string, Record<string, unknown>>(),
  target: null as null | { name: string; push: (s: unknown) => Promise<void> },
  targetError: null as Error | null,
  pushes: [] as unknown[],
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    projectBackup: {
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: `row${h.rows.size + 1}`, error: null, status: 'running', ...data }
        h.rows.set(row.id as string, row)
        return row
      }),
      update: vi.fn(async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = h.rows.get(where.id)
        if (!row) throw new Error('gone')
        Object.assign(row, data)
        return row
      }),
      findMany: vi.fn(async ({ where }: { where: Record<string, unknown> }) =>
        [...h.rows.values()]
          .filter((r) => {
            const err = (where.error as { startsWith?: string } | undefined)?.startsWith
            return (
              r.kind === where.kind &&
              r.status === where.status &&
              (!err || (typeof r.error === 'string' && r.error.startsWith(err)))
            )
          })
          .map((r) => ({ ...r, project: { slug: 'acme-1' } }))
      ),
      findFirst: vi.fn(async ({ where }: { where: { id: string; projectId: string } }) => {
        const row = h.rows.get(where.id)
        return row && row.projectId === where.projectId ? row : null
      }),
      delete: vi.fn(async ({ where }: { where: { id: string } }) => {
        h.rows.delete(where.id)
      }),
    },
  },
}))

vi.mock('@/lib/paths', () => ({
  getBackupsBasePath: () => h.base,
  getProjectVolumesPath: () => h.base,
}))

vi.mock('@/lib/backup-target', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/backup-target')>('../src/lib/backup-target')
  return {
    ...actual,
    selectBackupTarget: () => {
      if (h.targetError) throw h.targetError
      return h.target
    },
  }
})

// A fake `docker`: every spawn is logged and answered by h.behave.
vi.mock('child_process', () => ({
  exec: (_cmd: string, _opts: unknown, cb?: (e: Error | null, r: { stdout: string; stderr: string }) => void) => {
    const done = typeof _opts === 'function' ? (_opts as typeof cb) : cb
    done?.(null, { stdout: 'container-id\n', stderr: '' })
    return {} as never
  },
  spawn: (_command: string, args: string[]) => {
    h.calls.push(args)
    const child = new EventEmitter() as EventEmitter & { stdout: PassThrough; stderr: PassThrough; kill: () => void }
    child.stdout = new PassThrough()
    child.stderr = new PassThrough()
    child.kill = () => undefined
    const result = h.behave(args)
    setImmediate(() => {
      if (result.stdout) child.stdout.write(result.stdout)
      if (result.stderr) child.stderr.write(result.stderr)
      child.stdout.end()
      child.stderr.end()
      setImmediate(() => child.emit('close', result.code))
    })
    return child
  },
}))

import {
  OFFSITE_ERROR_PREFIX,
  InvalidBackupOptionsError,
  copyBackupOffsite,
  createDatabaseBackup,
  deleteBackup,
  retryOffsiteCopies,
} from '@/lib/backup'
import { prisma } from '@/lib/db'

const PROJECT = { id: 'p1', slug: 'acme-1' }
const isDump = (a: string[]) => a.includes('pg_dump')
const isRoles = (a: string[]) => a.includes('pg_dumpall')

beforeEach(async () => {
  h.base = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-backup-'))
  h.calls = []
  h.rows.clear()
  h.target = null
  h.targetError = null
  h.pushes = []
  h.behave = (args) => {
    if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
    if (isDump(args)) return { code: 0, stdout: 'PGDMP-binary-content' }
    if (isRoles(args)) return { code: 0, stdout: 'CREATE ROLE app_role;\n' }
    return { code: 0 }
  }
  vi.clearAllMocks()
})

afterEach(async () => {
  await fs.rm(h.base, { recursive: true, force: true })
})

const list = (dir = path.join(h.base, PROJECT.slug)) => fs.readdir(dir).catch(() => [] as string[])

describe('createDatabaseBackup: full (the default)', () => {
  it('dumps the whole database as supabase_admin and takes the roles and a manifest with it', async () => {
    const result = await createDatabaseBackup(PROJECT)
    expect(result.scope).toBe('full')

    const dump = h.calls.find(isDump)!
    expect(dump).toEqual(['exec', '-i', 'acme-1-db', 'pg_dump', '-Fc', '-U', 'supabase_admin', '-d', 'supabase_multitenant'])
    expect(dump.some((a) => a.startsWith('--schema'))).toBe(false)
    expect(h.calls.find(isRoles)).toContain('--roles-only')

    const files = (await list()).sort()
    expect(files).toEqual([result.fileName, `${result.fileName}.roles.sql`, `${result.fileName}.sha256`].sort())
    const manifest = await fs.readFile(path.join(h.base, 'acme-1', `${result.fileName}.sha256`), 'utf8')
    expect(manifest).toContain(`${result.sha256}  ${result.fileName}\n`)
    expect(manifest).toContain(`${result.fileName}.roles.sql\n`)
  })

  it('writes every file owner-only (mode 600), the directory 700', async () => {
    const result = await createDatabaseBackup(PROJECT)
    for (const name of [result.fileName, `${result.fileName}.roles.sql`, `${result.fileName}.sha256`]) {
      const stat = await fs.stat(path.join(h.base, 'acme-1', name))
      expect((stat.mode & 0o777).toString(8)).toBe('600')
    }
    expect(((await fs.stat(path.join(h.base, 'acme-1'))).mode & 0o777).toString(8)).toBe('700')
  })

  it('the row is completed with the dump size and sha256', async () => {
    const result = await createDatabaseBackup(PROJECT)
    const row = h.rows.get(result.id)!
    expect(row.status).toBe('completed')
    expect(row.sha256).toBe(result.sha256)
    expect(row.sizeBytes).toBe(BigInt('PGDMP-binary-content'.length))
  })

  it('a failing roles dump fails the whole backup and leaves no file behind', async () => {
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=postgres\n' }
      if (isRoles(args)) return { code: 1, stderr: 'pg_dumpall: error: permission denied' }
      return { code: 0, stdout: 'PGDMP' }
    }
    await expect(createDatabaseBackup(PROJECT)).rejects.toThrow(/roles dump failed/)
    expect(await list()).toEqual([])
    expect([...h.rows.values()][0].status).toBe('failed')
  })

  it('an empty roles dump is a failure, not a quiet success', async () => {
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=postgres\n' }
      if (isRoles(args)) return { code: 0, stdout: '' }
      return { code: 0, stdout: 'PGDMP' }
    }
    await expect(createDatabaseBackup(PROJECT)).rejects.toThrow(/roles dump failed/)
    expect(await list()).toEqual([])
  })

  it('a failing pg_dump leaves no dump, roles or manifest file, and takes no roles dump', async () => {
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=postgres\n' }
      if (isDump(args)) return { code: 1, stderr: 'pg_dump: error: boom' }
      return { code: 0, stdout: 'x' }
    }
    await expect(createDatabaseBackup(PROJECT)).rejects.toThrow(/pg_dump failed/)
    expect(await list()).toEqual([])
    expect(h.calls.some(isRoles)).toBe(false)
  })

  it('an empty dump is a failure', async () => {
    h.behave = (args) => (args[0] === 'inspect' ? { code: 0, stdout: 'POSTGRES_DB=postgres\n' } : { code: 0, stdout: '' })
    await expect(createDatabaseBackup(PROJECT)).rejects.toThrow(/empty dump/)
    expect(await list()).toEqual([])
  })
})

describe('createDatabaseBackup: partial (the old mode, kept)', () => {
  it('naming schemas runs the old dump: no owners, no grants, only those schemas, no roles file', async () => {
    const result = await createDatabaseBackup(PROJECT, { schemas: ['public', 'auth', 'storage'] })
    expect(result.scope).toBe('partial')
    expect(h.calls.find(isDump)).toEqual([
      'exec', '-i', 'acme-1-db', 'pg_dump', '-Fc', '--no-owner', '--no-acl', '-U', 'postgres',
      '-d', 'supabase_multitenant', '--schema=public', '--schema=auth', '--schema=storage',
    ])
    expect(h.calls.some(isRoles)).toBe(false)
    expect(await list()).toEqual([result.fileName])
  })

  it('scope "partial" alone uses the old default schemas', async () => {
    await createDatabaseBackup(PROJECT, { scope: 'partial' })
    expect(h.calls.find(isDump)).toContain('--schema=storage')
  })
})

describe('createDatabaseBackup: hostile options', () => {
  it.each([
    [{ schemas: [] }],
    [{ schemas: ['--exclude-schema=auth'] }],
    [{ schemas: 'public' }],
    [{ schemas: ['public;drop'] }],
    [{ scope: 'everything' }],
    [{ scope: 'full', schemas: ['public'] }],
    [{ scope: { $ne: null } }],
  ])('%j is refused before any row, file or docker call exists', async (options) => {
    await expect(createDatabaseBackup(PROJECT, options as never)).rejects.toThrow(InvalidBackupOptionsError)
    expect(h.rows.size).toBe(0)
    expect(h.calls).toEqual([])
    expect(await list()).toEqual([])
  })
})

describe('off-box copy', () => {
  const okTarget = () => ({
    name: 'rsync',
    push: async (set: unknown) => {
      h.pushes.push(set)
    },
  })

  it('does nothing when no target is configured', async () => {
    const result = await createDatabaseBackup(PROJECT)
    expect(result.offsite).toBeUndefined()
    expect(h.pushes).toEqual([])
  })

  it('pushes dump, roles and manifest (manifest last) after the backup completed', async () => {
    h.target = okTarget()
    const result = await createDatabaseBackup(PROJECT)
    expect(result.offsite).toEqual({ target: 'rsync', ok: true })
    expect(h.pushes).toEqual([
      {
        slug: 'acme-1',
        dir: path.join(h.base, 'acme-1'),
        files: [result.fileName, `${result.fileName}.roles.sql`, `${result.fileName}.sha256`],
      },
    ])
    expect(h.rows.get(result.id)!.error).toBeNull()
  })

  it('a partial dump pushes just the dump', async () => {
    h.target = okTarget()
    const result = await createDatabaseBackup(PROJECT, { schemas: ['public'] })
    expect((h.pushes[0] as { files: string[] }).files).toEqual([result.fileName])
  })

  it('a failing copy does NOT fail the backup, is flagged on the row, and leaks no host or path', async () => {
    h.target = {
      name: 'rsync',
      push: async () => {
        throw new Error('rsync failed: ssh: connect to host backup-host.internal.example port 22: Connection refused /etc/smt/key')
      },
    }
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const result = await createDatabaseBackup(PROJECT)
    expect(result.offsite?.ok).toBe(false)
    const row = h.rows.get(result.id)!
    expect(row.status).toBe('completed')
    expect(String(row.error)).toMatch(new RegExp(`^${OFFSITE_ERROR_PREFIX}`))
    for (const text of [String(row.error), JSON.stringify(result)]) {
      expect(text).not.toContain('backup-host.internal.example')
      expect(text).not.toContain('/etc/smt/key')
    }
    expect(spy.mock.calls.flat().join(' ')).toContain('backup-host.internal.example')
    spy.mockRestore()
  })

  it('a misconfigured target is reported on the backup instead of silently skipped', async () => {
    const { BackupTargetConfigError } = await vi.importActual<typeof import('../src/lib/backup-target')>(
      '../src/lib/backup-target'
    )
    h.targetError = new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_HOST is not set')
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const result = await createDatabaseBackup(PROJECT)
    expect(result.offsite?.ok).toBe(false)
    expect(String(h.rows.get(result.id)!.error)).toMatch(new RegExp(`^${OFFSITE_ERROR_PREFIX}`))
    spy.mockRestore()
  })

  it('copyBackupOffsite never throws, even when the row is gone', async () => {
    h.target = okTarget()
    await expect(
      copyBackupOffsite({ id: 'missing', fileName: 'a.dump', filePath: '/x/a.dump', slug: 'acme-1', sidecars: false })
    ).resolves.toEqual({ target: 'rsync', ok: true })
  })

  it('retries failed copies later, flips the flag, and skips backups that were pruned', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    h.target = { name: 'rsync', push: async () => Promise.reject(new Error('down')) }
    const first = await createDatabaseBackup(PROJECT)
    expect(String(h.rows.get(first.id)!.error)).toMatch(/^off-box copy failed/)

    // A second failed backup whose files were pruned meanwhile.
    h.rows.set('ghost', {
      id: 'ghost', kind: 'database', status: 'completed', error: `${OFFSITE_ERROR_PREFIX}: x`,
      fileName: 'gone.dump', filePath: path.join(h.base, 'acme-1', 'gone.dump'),
    })

    h.target = okTarget()
    expect(await retryOffsiteCopies()).toBe(1)
    expect(h.rows.get(first.id)!.error).toBeNull()
    expect(h.pushes).toHaveLength(1)
    expect(String(h.rows.get('ghost')!.error)).toMatch(/^off-box copy failed/)
    // Nothing left to retry: a second pass copies nothing.
    expect(await retryOffsiteCopies()).toBe(0)
    spy.mockRestore()
  })

  it('retryOffsiteCopies does nothing when no target is configured', async () => {
    h.rows.set('r', { id: 'r', kind: 'database', status: 'completed', error: `${OFFSITE_ERROR_PREFIX}: x` })
    expect(await retryOffsiteCopies()).toBe(0)
    expect(prisma.projectBackup.findMany).not.toHaveBeenCalled()
  })

  it('one failing retry does not stop the next', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    h.target = { name: 'rsync', push: async () => Promise.reject(new Error('down')) }
    const a = await createDatabaseBackup(PROJECT)
    const b = await createDatabaseBackup({ id: 'p1', slug: 'acme-1' })
    let n = 0
    h.target = {
      name: 'rsync',
      push: async () => {
        if (n++ === 0) throw new Error('still down')
      },
    }
    const copied = await retryOffsiteCopies()
    expect(copied).toBe(1)
    expect([a.id, b.id].filter((id) => h.rows.get(id)!.error === null)).toHaveLength(1)
    spy.mockRestore()
  })
})

describe('deleting a backup removes its roles file and manifest too', () => {
  it('deleteBackup removes all three files and the row, and only for the right project', async () => {
    const result = await createDatabaseBackup(PROJECT)
    expect(await list()).toHaveLength(3)
    expect(await deleteBackup(result.id, 'other-project')).toBe(false)
    expect(await list()).toHaveLength(3)
    expect(await deleteBackup(result.id, 'p1')).toBe(true)
    expect(await list()).toEqual([])
    expect(h.rows.size).toBe(0)
  })
})
