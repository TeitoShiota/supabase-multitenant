import { promises as fs } from 'fs'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// Reviewer attack cases, round 3. Classes:
//  1. The restore script is SQL text built around names the backup supplies (schema names from the
//     restore list, role names from the roles file). They are put into DO $smbt$ ... $smbt$ blocks;
//     the "plain identifier" check lets `$` through, so a name holding the tag `$smbt$` ends the
//     dollar quote early. Measured live (supabase/postgres 17.6.1.136): a project with a schema
//     `x$smbt$` or a role `r$smbt$--` can never be panel-restored (`syntax error at or near ...`).
//  2. Statements in the rendered replay that end the outer transaction. `pg_restore -f` without
//     --single-transaction writes `BEGIN; ... lo_open ... COMMIT;` around every large object. Inside
//     the script's own BEGIN that COMMIT commits the role stubs, the wipe and the replay so far.
//  3. Same-second file names: the storage import still builds its name without the exclusive claim,
//     so it renames its upload over an existing storage backup's file.
//  4. Backups that never leave the box: storage archives and imported dumps are never pushed.
//  5. The roles file is what makes a full backup restorable into another cluster; no unit test
//     notices when the restore stops passing it on.

const h = vi.hoisted(() => ({
  base: '',
  calls: [] as string[][],
  behave: (args: string[]): { code: number; stdout?: string; stderr?: string } => (args ? { code: 0 } : { code: 0 }),
  rows: new Map<string, Record<string, unknown>>(),
  files: new Map<string, string>(),
  target: null as null | { name: string; push: (s: unknown) => Promise<void> },
  pushes: [] as { files: string[] }[],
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
      findMany: vi.fn(async ({ where }: { where: Record<string, unknown> }) =>
        [...h.rows.values()]
          .filter((r) => {
            const prefixes = ((where.OR as { error?: { startsWith?: string } }[] | undefined) ?? [])
              .map((c) => c.error?.startsWith)
              .filter((p): p is string => typeof p === 'string')
            const errorOk = prefixes.length === 0 || prefixes.some((p) => typeof r.error === 'string' && r.error.startsWith(p))
            return (where.kind === undefined || r.kind === where.kind) && r.status === where.status && errorOk
          })
          .map((r) => ({ ...r, project: { slug: 'acme-1' } }))
      ),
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
  return { ...actual, selectBackupTarget: () => h.target }
})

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
  createStorageBackup,
  importDatabaseBackup,
  importStorageBackup,
  restoreDatabaseBackup,
  retryOffsiteCopies,
  settleOffsiteCopies,
} from '@/lib/backup'
import { buildRestoreScript, coveredSchemas, parseRoleNames } from '@/lib/backup-restore-grants'
import { resetOffsiteInFlightForRestart, resetOffsiteRetryState } from '@/lib/backup-offsite'

const PROJECT = { id: 'p1', slug: 'acme-1' }
const TARGET = { id: 'p2', slug: 'acme-2', status: 'active' }

beforeEach(async () => {
  h.base = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-review-r3-'))
  h.calls = []
  h.rows.clear()
  h.files.clear()
  h.target = null
  h.pushes = []
  resetOffsiteInFlightForRestart()
  resetOffsiteRetryState()
  h.behave = () => ({ code: 0 })
  vi.clearAllMocks()
})

afterEach(async () => {
  vi.useRealTimers()
  await fs.rm(h.base, { recursive: true, force: true })
})

const gzipBody = (tail: string) =>
  new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new Uint8Array([0x1f, 0x8b, ...Buffer.from(tail)]))
      c.close()
    },
  })

/** Every DO block of the script, with the text between its opening and closing tag. */
function dollarBodies(script: string): string[] {
  const out: string[] = []
  const re = /DO \$smbt\$/g
  let m: RegExpExecArray | null
  while ((m = re.exec(script))) {
    const start = m.index + m[0].length
    const end = script.indexOf('$smbt$', start)
    out.push(script.slice(start, end))
    re.lastIndex = end + 6
  }
  return out
}

describe('class 1: names from the backup must not end the DO block dollar quote', () => {
  // Every name the check accepts must stay data. Measured live: `x$smbt$` -> script.sql:62 syntax
  // error; `r$smbt$--` -> script.sql:8 syntax error. Either refuse such names (and say so) or quote
  // them so the block parses; a name must never become SQL text.
  const hostile = ['x$smbt$', 'r$smbt$--', 'a$smbt$;select 1;--']

  it.each(hostile)('schema name %j: every DO block still ends where the script means it to', (name) => {
    const list = [';', `210; 2615 16400 SCHEMA - ${name} supabase_admin`, `211; 1259 16401 TABLE ${name} t supabase_admin`].join('\n')
    const script = buildRestoreScript('/tmp/smbt-restore.sql', { coveredSchemas: coveredSchemas(list) })
    for (const body of dollarBodies(script)) {
      expect(body.trimEnd().endsWith('END')).toBe(true)
    }
  })

  it.each(hostile)('role name %j from the roles file: every DO block still ends where the script means it to', (name) => {
    const quoted = `"${name.replace(/"/g, '""')}"`
    const script = buildRestoreScript('/tmp/smbt-restore.sql', { roles: parseRoleNames(`CREATE ROLE ${quoted};\n`) })
    for (const body of dollarBodies(script)) {
      expect(body.trimEnd().endsWith('END')).toBe(true)
    }
  })
})

describe('class 2: the replay must not end the outer transaction', () => {

  it('the error says "nothing was changed" only when the script really ran in one transaction', async () => {
    // explainRestoreFailure adds "nothing was changed" to every failure, also to a psql that
    // printed "WARNING: there is already a transaction in progress" (live: users and buckets were
    // already replaced). A failure after a COMMIT in the replay must not claim that.
    const { explainRestoreFailure } = await import('@/lib/backup-restore-grants')
    const stderr =
      'psql:/tmp/smbt-restore.sql:91: WARNING:  there is already a transaction in progress\n' +
      'psql:/tmp/smbt-restore.sql:120: ERROR:  role "app_reader" does not exist'
    expect(explainRestoreFailure(stderr, 'acme-2').toLowerCase()).not.toContain('nothing was changed')
  })
})

describe('class 3: every writer claims its file name', () => {
  it('a storage import in the same second as a storage backup does not replace that backup file', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-25T08:00:00.000Z'))
    const volume = path.join(h.base, '..', 'projects', PROJECT.slug, 'docker', 'volumes', 'storage')
    h.behave = (args) => {
      if (args[0] === 'czf') {
        // tar czf <file> ...: write a recognisable archive
        void fs.writeFile(args[1], 'first-archive')
      }
      return { code: 0 }
    }
    await fs.mkdir(volume, { recursive: true })
    try {
      const first = await createStorageBackup(PROJECT)
      const firstPath = h.rows.get(first.id)!.filePath as string
      await fs.writeFile(firstPath, 'first-archive')
      const second = await importStorageBackup(PROJECT, gzipBody('second'))
      expect(second.fileName).not.toBe(first.fileName)
      expect(await fs.readFile(firstPath, 'utf8')).toBe('first-archive')
    } finally {
      await fs.rm(path.join(h.base, '..', 'projects', PROJECT.slug), { recursive: true, force: true })
    }
  })
})

describe('class 4: every backup leaves the box', () => {
  const okTarget = () => ({
    name: 'rsync',
    push: async (set: unknown) => {
      h.pushes.push(set as { files: string[] })
    },
  })

  it('an imported database dump is copied off-box (or owed: pending) once a target is configured', async () => {
    h.target = okTarget()
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(Buffer.from('PGDMP-imported')))
        c.close()
      },
    })
    const imported = await importDatabaseBackup(PROJECT, body)
    await settleOffsiteCopies()
    await retryOffsiteCopies(20, Date.now())
    await settleOffsiteCopies()
    const pushed = h.pushes.some((p) => p.files.includes(imported.fileName))
    const owed = String(h.rows.get(imported.id)!.error ?? '').startsWith('off-box copy')
    expect(pushed || owed).toBe(true)
  })

  it('a storage backup is copied off-box (or owed) once a target is configured', async () => {
    h.target = okTarget()
    const volume = path.join(h.base, '..', 'projects', PROJECT.slug, 'docker', 'volumes', 'storage')
    await fs.mkdir(volume, { recursive: true })
    h.behave = (args) => {
      if (args[0] === 'czf') void fs.writeFile(args[1], 'archive')
      return { code: 0 }
    }
    try {
      const backup = await createStorageBackup(PROJECT)
      await settleOffsiteCopies()
      await retryOffsiteCopies(20, Date.now())
      await settleOffsiteCopies()
      const pushed = h.pushes.some((p) => p.files.includes(backup.fileName))
      const owed = String(h.rows.get(backup.id)!.error ?? '').startsWith('off-box copy')
      expect(pushed || owed).toBe(true)
    } finally {
      await fs.rm(path.join(h.base, '..', 'projects', PROJECT.slug), { recursive: true, force: true })
    }
  })
})

describe('class 5: the roles file reaches the restore', () => {
  it('roles the backup names are created as stubs inside the restore transaction', async () => {
    const dump = path.join(h.base, 'y.dump')
    await fs.writeFile(dump, 'PGDMP')
    await fs.writeFile(`${dump}.roles.sql`, 'CREATE ROLE app_reader;\nALTER ROLE app_reader WITH NOLOGIN;\n')
    h.rows.set('b2', { id: 'b2', kind: 'database', status: 'completed', fileName: 'y.dump', filePath: dump, restoreCount: 0 })
    let script = ''
    h.behave = (args) => {
      if (args[0] === 'inspect') return { code: 0, stdout: 'POSTGRES_DB=supabase_multitenant\n' }
      if (args.includes('pg_restore') && args.includes('-l')) {
        return { code: 0, stdout: [';', '210; 1259 16400 TABLE public p supabase_admin', '3700; 0 0 ACL public TABLE p supabase_admin'].join('\n') }
      }
      if (args.includes('psql') && args.includes('-tAc')) return { code: 0, stdout: '1\n' }
      return { code: 0 }
    }
    const origWrite = fs.writeFile
    const spy = vi.spyOn(fs, 'writeFile').mockImplementation(async (file, data, opts) => {
      if (String(file).endsWith('.restore.script.sql')) script = String(data)
      return origWrite(file, data as string, opts as never)
    })
    try {
      await restoreDatabaseBackup('b2', TARGET, { overwrite: true })
    } finally {
      spy.mockRestore()
    }
    expect(script).toContain("'app_reader'")
    expect(script.indexOf("'app_reader'")).toBeLessThan(script.indexOf('\\i '))
  })
})
