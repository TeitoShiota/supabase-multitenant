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
            const starts = (c: unknown) => (c as { error?: { startsWith?: string } } | undefined)?.error?.startsWith
            const prefixes = [
              starts(where),
              ...((where.OR as unknown[] | undefined) ?? []).map(starts),
            ].filter((p): p is string => typeof p === 'string')
            const errorOk =
              prefixes.length === 0 || prefixes.some((p) => typeof r.error === 'string' && r.error.startsWith(p))
            return (where.kind === undefined || r.kind === where.kind) && r.status === where.status && errorOk
          })
          .map((r) => ({ ...r, project: { slug: 'acme-1' } }))
      ),
      findFirst: vi.fn(async ({ where }: { where: { id: string; projectId: string } }) => {
        const row = h.rows.get(where.id)
        return row && row.projectId === where.projectId ? row : null
      }),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => h.rows.get(where.id) ?? null),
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
  OFFSITE_PENDING,
  InvalidBackupOptionsError,
  copyBackupOffsite,
  createDatabaseBackup,
  deleteBackup,
  restoreDatabaseBackup,
  retryOffsiteCopies,
  settleOffsiteCopies,
} from '@/lib/backup'
import { resetOffsiteInFlightForRestart, resetOffsiteRetryState } from '@/lib/backup-offsite'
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
  resetOffsiteInFlightForRestart()
  resetOffsiteRetryState()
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
    // Handed to the background: the request does not wait for rsync, and the row says so.
    expect(result.offsite).toEqual({ target: 'rsync', ok: false, pending: true })
    expect(h.rows.get(result.id)!.status).toBe('completed')
    expect(h.rows.get(result.id)!.error).toBe(OFFSITE_PENDING)
    await settleOffsiteCopies()
    expect(h.pushes).toEqual([
      {
        slug: 'acme-1',
        dir: path.join(h.base, 'acme-1'),
        files: [result.fileName, `${result.fileName}.roles.sql`, `${result.fileName}.sha256`],
      },
    ])
    expect(h.rows.get(result.id)!.error).toBeNull()
  })

  it('every file the push names exists on disk when it is pushed, and the manifest lists the dump and roles', async () => {
    // Guards the create path itself, not buildRsyncArgs: a push that names a file the backup did
    // not write (or leaves one out) is caught here, whatever the target does with it.
    let seen: string[] = []
    h.target = {
      name: 'rsync',
      push: async (set: unknown) => {
        const s = set as { dir: string; files: string[] }
        seen = await Promise.all(
          s.files.map(async (f) => `${f}:${(await fs.stat(path.join(s.dir, f))).size > 0}`)
        )
        h.pushes.push(set)
      },
    }
    const result = await createDatabaseBackup(PROJECT)
    await settleOffsiteCopies()
    expect(seen).toEqual([
      `${result.fileName}:true`,
      `${result.fileName}.roles.sql:true`,
      `${result.fileName}.sha256:true`,
    ])
    const manifest = await fs.readFile(path.join(h.base, 'acme-1', `${result.fileName}.sha256`), 'utf8')
    expect(manifest).toContain(result.fileName)
    expect(manifest).toContain(`${result.fileName}.roles.sql`)
  })

  it('a partial dump pushes just the dump', async () => {
    h.target = okTarget()
    const result = await createDatabaseBackup(PROJECT, { schemas: ['public'] })
    await settleOffsiteCopies()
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
    await settleOffsiteCopies()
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

  it('the create call does not wait for a slow copy', async () => {
    let release: () => void = () => undefined
    let started: () => void = () => undefined
    const pushStarted = new Promise<void>((resolve) => (started = resolve))
    h.target = {
      name: 'rsync',
      push: () =>
        new Promise<void>((resolve) => {
          release = resolve
          started()
        }),
    }
    const result = await createDatabaseBackup(PROJECT) // would hang here if it awaited the push
    expect(result.offsite).toEqual({ target: 'rsync', ok: false, pending: true })
    expect(h.rows.get(result.id)!.error).toBe(OFFSITE_PENDING)
    await pushStarted
    release()
    await settleOffsiteCopies()
    expect(h.rows.get(result.id)!.error).toBeNull()
  })

  it('a restart in the middle of the copy leaves a row the next pass picks up', async () => {
    // Simulate the process dying while the push runs: the push never resolves, nothing writes
    // the row again. The row must already say "owed", not "done".
    h.target = { name: 'rsync', push: () => new Promise<void>(() => undefined) }
    const result = await createDatabaseBackup(PROJECT)
    expect(h.rows.get(result.id)!.error).toBe(OFFSITE_PENDING)
    // "New process": nothing in flight, a working target.
    resetOffsiteInFlightForRestart()
    h.target = okTarget()
    expect(await retryOffsiteCopies()).toBe(1)
    expect(h.rows.get(result.id)!.error).toBeNull()
    expect(h.pushes).toHaveLength(1)
  })

  it('copyBackupOffsite never throws, even when the row is gone', async () => {
    h.target = okTarget()
    const dir = path.join(h.base, 'acme-1')
    await fs.mkdir(dir, { recursive: true })
    await fs.writeFile(path.join(dir, 'a.dump'), 'x')
    await expect(
      copyBackupOffsite({ id: 'missing', fileName: 'a.dump', filePath: path.join(dir, 'a.dump'), slug: 'acme-1', sidecars: false })
    ).resolves.toEqual({ target: 'rsync', ok: true })
  })

  it('retries failed copies later, flips the flag, and gives up on backups whose files are gone', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    h.target = { name: 'rsync', push: async () => Promise.reject(new Error('down')) }
    const first = await createDatabaseBackup(PROJECT)
    await settleOffsiteCopies()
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
    // Abandoned, not retried for ever.
    expect(String(h.rows.get('ghost')!.error)).toMatch(/^off-box copy abandoned/)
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
    await settleOffsiteCopies()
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

describe('panel restore keeps privileges (constitution IV)', () => {
  const TARGET = { id: 'p2', slug: 'acme-2', status: 'active' }
  const FULL_LISTING = [
    ';',
    '3673; 0 0 ACL - SCHEMA app_private supabase_admin',
    '3700; 0 0 ACL public TABLE secrets supabase_admin',
    '210; 1259 16400 TABLE public p supabase_admin',
  ].join('\n')
  const NO_ACL_LISTING = ';\n210; 1259 16400 TABLE public p supabase_admin\n'

  async function restoreWith(listing: string) {
    const dump = path.join(h.base, 'x.dump')
    await fs.writeFile(dump, 'PGDMP')
    h.rows.set('b1', { id: 'b1', kind: 'database', status: 'completed', fileName: 'x.dump', filePath: dump })
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
      if (args.includes('pg_restore') && args.includes('-l')) return { code: 0, stdout: listing }
      if (args.includes('psql') && args.includes('-tAc')) return { code: 0, stdout: '0\n' }
      return { code: 0 }
    }
    h.calls = []
    await restoreDatabaseBackup('b1', TARGET)
    return h.calls.filter((a) => a[0] === 'exec')
  }

  it('a dump with ACL entries is rendered to SQL (ACLs kept) and run by psql in ONE transaction script', async () => {
    const execs = await restoreWith(FULL_LISTING)
    const render = execs.find((a) => a.includes('bash') && a.includes('smbt-render'))!
    const psql = execs.find((a) => a.includes('psql') && a.includes('-f'))!
    expect(render).toBeDefined()
    expect(render).not.toContain('--no-acl') // the whole point: grants and revokes survive
    // The render shell runs pg_restore --single-transaction (one BEGIN/COMMIT, no per-blob ones).
    expect(render.join(' ')).toContain('--single-transaction')
    expect(render.join(' ')).toContain('--no-owner')
    expect(psql).toEqual(expect.arrayContaining(['-U', 'supabase_admin', '-f', '/tmp/smbt-restore.script.sql']))
    // Never the old direct restore (it would drop ACLs).
    expect(execs.some((a) => a.includes('pg_restore') && a.includes('-d'))).toBe(false)
  })

  it('a dump without ACL entries is rendered with --no-acl and still runs in the one-transaction script', async () => {
    const execs = await restoreWith(NO_ACL_LISTING)
    const render = execs.find((a) => a.includes('bash') && a.includes('smbt-render'))!
    expect(render).toContain('--no-acl')
    expect(execs.some((a) => a.includes('psql') && a.includes('-f'))).toBe(true)
    // Never a direct pg_restore into the database: its wipe could not share the transaction.
    expect(execs.some((a) => a.includes('pg_restore') && a.includes('-d'))).toBe(false)
  })

  it('a failing render stops the restore before anything touches the database', async () => {
    const dump = path.join(h.base, 'y.dump')
    await fs.writeFile(dump, 'PGDMP')
    h.rows.set('b2', { id: 'b2', kind: 'database', status: 'completed', fileName: 'y.dump', filePath: dump })
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
      if (args.includes('pg_restore') && args.includes('-l')) return { code: 0, stdout: FULL_LISTING }
      if (args.includes('psql') && args.includes('-tAc')) return { code: 0, stdout: '0\n' }
      if (args.includes('smbt-render')) return { code: 1, stderr: 'boom' }
      return { code: 0 }
    }
    h.calls = []
    await expect(restoreDatabaseBackup('b2', TARGET)).rejects.toThrow(/pg_restore failed/)
    expect(h.calls.some((a) => a.includes('psql') && a.includes('-f'))).toBe(false)
    // temp files are cleaned up either way
    await expect(fs.stat(`${dump}.restore.script.sql`)).rejects.toThrow()
    await expect(fs.stat(`${dump}.restore.list`)).rejects.toThrow()
  })
})
