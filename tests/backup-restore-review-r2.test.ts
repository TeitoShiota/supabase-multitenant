import { promises as fs } from 'fs'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// Reviewer attack cases, round 2. Two classes:
//  1. A panel restore clears the target's end users and storage rows in their own psql commands,
//     BEFORE the replay runs in its transaction. When the replay then fails, the users are gone and
//     nothing rolls them back. The full dump adds new ways for the replay to fail (an ACL naming a
//     role the target lacks, the default-privilege script), so this now happens on real restores.
//  2. Two database backups of one project in the same second get the same file name. The second
//     dump truncates the first one's file while its row still says completed with the old sha256,
//     and the off-box copy of the second reports success against a write-once target that keeps the
//     first content.

const h = vi.hoisted(() => ({
  base: '',
  calls: [] as string[][],
  behave: (args: string[]): { code: number; stdout?: string; stderr?: string } => (args ? { code: 0 } : { code: 0 }),
  rows: new Map<string, Record<string, unknown>>(),
  dumps: 0,
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    projectBackup: {
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: `row${h.rows.size + 1}`, error: null, status: 'running', restoreCount: 0, ...data }
        h.rows.set(row.id as string, row)
        return row
      }),
      update: vi.fn(async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = h.rows.get(where.id)
        if (!row) throw new Error('gone')
        Object.assign(row, data)
        return row
      }),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => h.rows.get(where.id) ?? null),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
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

import { createDatabaseBackup, restoreDatabaseBackup } from '@/lib/backup'
import { resetOffsiteInFlightForRestart, resetOffsiteRetryState } from '@/lib/backup-offsite'

const TARGET = { id: 'p2', slug: 'acme-2', status: 'active' }

const USERS_AND_OBJECTS = [
  '4001; 0 16760 TABLE DATA auth users supabase_auth_admin',
  '4002; 0 16761 TABLE DATA auth identities supabase_auth_admin',
  '4010; 0 16800 TABLE DATA storage buckets supabase_storage_admin',
  '4011; 0 16801 TABLE DATA storage objects supabase_storage_admin',
]
// A full dump: it carries ACL entries, so the restore takes the rendered-script branch.
const ACL_LISTING = [
  ';',
  '210; 1259 16400 TABLE public p supabase_admin',
  ...USERS_AND_OBJECTS,
  '3700; 0 0 ACL public TABLE p supabase_admin',
].join('\n')
// An older partial dump without ACL entries: the single-transaction pg_restore branch.
const NO_ACL_LISTING = [';', '210; 1259 16400 TABLE public p supabase_admin', ...USERS_AND_OBJECTS].join('\n')

const isReplay = (a: string[]) =>
  (a.includes('psql') && a.includes('-f')) || (a.includes('pg_restore') && a.includes('-d'))

beforeEach(async () => {
  h.base = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-review-r2-'))
  h.calls = []
  h.rows.clear()
  h.dumps = 0
  resetOffsiteInFlightForRestart()
  resetOffsiteRetryState()
  vi.clearAllMocks()
})

afterEach(async () => {
  vi.useRealTimers()
  await fs.rm(h.base, { recursive: true, force: true })
})

async function failingRestore(listing: string, replayError: string) {
  const dump = path.join(h.base, 'x.dump')
  await fs.writeFile(dump, 'PGDMP')
  h.rows.set('b1', { id: 'b1', kind: 'database', status: 'completed', fileName: 'x.dump', filePath: dump, restoreCount: 0 })
  h.behave = (args) => {
    if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
    if (args.includes('pg_restore') && args.includes('-l')) return { code: 0, stdout: listing }
    if (args.includes('psql') && args.includes('-tAc')) return { code: 0, stdout: '3\n' }
    if (isReplay(args)) return { code: 3, stderr: replayError }
    return { code: 0 }
  }
  await expect(restoreDatabaseBackup('b1', TARGET, { overwrite: true })).rejects.toThrow()
  return h.calls.filter((a) => a[0] === 'exec')
}

/** Every command that empties a table but is not the replay itself (its own transaction). */
const wipesOutsideTheReplay = (execs: string[][]) =>
  execs.filter((a) => a.join(' ').toUpperCase().includes('TRUNCATE') && !isReplay(a))

describe('a failed restore must not have cleared the end users and storage rows', () => {
  it('full dump (ACL branch): a role the target lacks fails the replay, and auth.users is already empty', async () => {
    const execs = await failingRestore(ACL_LISTING, 'psql:/tmp/smbt-restore.sql:86: ERROR:  role "app_reader" does not exist')
    // Measured live (supabase/postgres 17.6.1.136): users 1 -> 0, buckets 1 -> 0 after this error.
    expect(wipesOutsideTheReplay(execs)).toEqual([])
  })

  it('full dump (ACL branch): the default-privilege script failing leaves the users in place', async () => {
    const execs = await failingRestore(
      ACL_LISTING,
      'psql:/tmp/smbt-restore.script.sql:37: ERROR:  query string argument of EXECUTE is null'
    )
    expect(wipesOutsideTheReplay(execs)).toEqual([])
  })

  it('dump without ACLs (single-transaction branch): a failing pg_restore leaves the users in place', async () => {
    const execs = await failingRestore(NO_ACL_LISTING, 'pg_restore: error: could not execute query: ERROR:  type "hstore" does not exist')
    expect(wipesOutsideTheReplay(execs)).toEqual([])
  })

  it('a dump with storage rows but no end users: the storage wipe is not committed before a failing replay', async () => {
    const listing = [';', '210; 1259 16400 TABLE public p supabase_admin', ...USERS_AND_OBJECTS.slice(2), '3700; 0 0 ACL public TABLE p supabase_admin'].join('\n')
    const execs = await failingRestore(listing, 'psql:/tmp/smbt-restore.sql:12: ERROR:  role "app_reader" does not exist')
    expect(wipesOutsideTheReplay(execs)).toEqual([])
  })
})

describe('two backups of one project in the same second', () => {
  function distinctDumps() {
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
      if (args.includes('pg_dump')) return { code: 0, stdout: `PGDMP-dump-number-${++h.dumps}` }
      if (args.includes('pg_dumpall')) return { code: 0, stdout: 'CREATE ROLE app_role;\n' }
      return { code: 0 }
    }
  }

  it('a double submit never leaves a completed row whose file now holds another dump', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-25T05:00:00.100Z'))
    distinctDumps()
    const project = { id: 'p1', slug: 'acme-1' }
    const first = await createDatabaseBackup(project)
    vi.setSystemTime(new Date('2026-12-25T05:00:00.900Z'))
    const second = await createDatabaseBackup(project).catch((e: Error) => e)

    // Either the second is refused, or it gets its own file. What must not happen: one file for two
    // completed rows, the first row's sha256 no longer matching its file.
    const firstFile = await fs.readFile(path.join(h.base, 'acme-1', first.fileName), 'utf8')
    expect(firstFile).toBe('PGDMP-dump-number-1')
    if (!(second instanceof Error)) expect(second.fileName).not.toBe(first.fileName)
  })

  it('the second backup of the same second never shares a roles file or manifest with the first', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-25T06:00:00.000Z'))
    distinctDumps()
    const project = { id: 'p1', slug: 'acme-1' }
    const first = await createDatabaseBackup(project)
    const manifestBefore = await fs.readFile(path.join(h.base, 'acme-1', `${first.fileName}.sha256`), 'utf8')
    await createDatabaseBackup(project).catch(() => null)
    const manifestAfter = await fs.readFile(path.join(h.base, 'acme-1', `${first.fileName}.sha256`), 'utf8')
    expect(manifestAfter).toBe(manifestBefore)
  })
})
