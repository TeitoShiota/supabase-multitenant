import { execFileSync } from 'child_process'
import { randomBytes } from 'crypto'
import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

// Reviewer attack cases, round 3, against REAL Postgres (supabase/postgres). Drives the real
// createDatabaseBackup + restoreDatabaseBackup with real docker; only the panel's own database is an
// in-memory map. Starts four containers, so it only runs with SMT_RESTORE_LIVE=1 under the preview
// lock: `flock <lock> env SMT_RESTORE_LIVE=1 npx vitest run tests/backup-restore-live-review-r3.test.ts`.
//
// Classes:
//  - statements in the rendered replay that end the script's own transaction: `pg_restore -f`
//    writes `BEGIN; ... lo_open ... COMMIT;` around every large object. Measured on fac0d59: a
//    restore that then fails reports "nothing was changed" while the target's users and buckets are
//    already the backup's; a restore that should succeed fails at the default-privilege put-back
//    (its ON COMMIT DROP temp table is gone) after committing the wipe.
//  - names from the backup that end the script's dollar quotes: a schema called `x$smbt$` makes the
//    restore script a syntax error, so such a project can never be restored.

const LIVE = process.env.SMT_RESTORE_LIVE === '1'
const IMAGE = process.env.SMT_RESTORE_IMAGE ?? 'supabase/postgres:17.6.1.136'

const h = vi.hoisted(() => ({ base: '', rows: new Map<string, Record<string, unknown>>() }))

vi.mock('@/lib/db', () => ({
  prisma: {
    projectBackup: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: `row${h.rows.size + 1}`, error: null, restoreCount: 0, ...data }
        h.rows.set(row.id as string, row)
        return row
      },
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = h.rows.get(where.id)
        if (!row) throw new Error('gone')
        for (const [k, v] of Object.entries(data)) {
          row[k] = v && typeof v === 'object' && 'increment' in v ? Number(row[k] ?? 0) + Number(v.increment) : v
        }
        return row
      },
      findUnique: async ({ where }: { where: { id: string } }) => h.rows.get(where.id) ?? null,
      findFirst: async () => null,
      findMany: async () => [],
    },
  },
}))

vi.mock('@/lib/paths', () => ({
  getBackupsBasePath: () => h.base,
  getProjectVolumesPath: () => h.base,
}))

import { createDatabaseBackup, restoreDatabaseBackup } from '@/lib/backup'

const tag = `r3${process.pid}`
const S1 = `smtrev-${tag}-s1` // large object + custom role
const T1 = `smtrev-${tag}-t1`
const S2 = `smtrev-${tag}-s2` // schema whose name holds the script's dollar-quote tag
const T2 = `smtrev-${tag}-t2`
const ALL = [S1, T1, S2, T2]

const docker = (args: string[], input?: string) =>
  execFileSync('docker', args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 120_000 })
const sql = (slug: string, text: string) =>
  docker(['exec', '-i', `${slug}-db`, 'psql', '-X', '-q', '-U', 'supabase_admin', '-d', 'supabase_multitenant', '-v', 'ON_ERROR_STOP=1'], text)
const one = (slug: string, query: string) =>
  docker(['exec', '-i', `${slug}-db`, 'psql', '-X', '-tA', '-U', 'supabase_admin', '-d', 'supabase_multitenant'], query).trim()

const PLATFORM = `
create table if not exists auth.identities(id text, user_id uuid references auth.users(id) on delete cascade, provider text, primary key (provider, id));
create schema if not exists storage authorization supabase_storage_admin;
create table if not exists storage.buckets(id text primary key, name text);
create table if not exists storage.objects(id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets(id), name text);
grant all on auth.identities to postgres; grant all on storage.buckets, storage.objects to postgres;
`
const person = (who: string) => `
insert into auth.users(id, instance_id, aud, role, email)
  values (gen_random_uuid(), '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', '${who}@example.test');
insert into storage.buckets(id, name) values ('${who}', '${who}');
`

async function startAll() {
  for (const slug of ALL) {
    const password = randomBytes(16).toString('hex')
    docker([
      'run', '-d', '--name', `${slug}-db`, '--network', 'none', '-e', `POSTGRES_PASSWORD=${password}`,
      '-e', 'POSTGRES_DB=supabase_multitenant', '--rm=true', IMAGE,
      'postgres', '-c', 'config_file=/etc/postgresql/postgresql.conf',
    ])
  }
  for (const slug of ALL) {
    for (let i = 0; ; i++) {
      try {
        if (one(slug, 'select 1') === '1') break
      } catch {
        if (i > 90) throw new Error(`${slug} never became ready`)
      }
      await new Promise((r) => setTimeout(r, 2000))
    }
  }
  await new Promise((r) => setTimeout(r, 8000))
  for (const slug of ALL) sql(slug, PLATFORM)
}

function stopAll() {
  for (const slug of ALL) {
    try {
      docker(['exec', '-u', 'postgres', `${slug}-db`, 'pg_ctl', '-D', '/var/lib/postgresql/data', 'stop', '-m', 'fast'])
    } catch {
      // already gone; --rm=true removes it once stopped
    }
  }
}

const state = (slug: string) =>
  one(
    slug,
    "select (select string_agg(email, ',' order by email) from auth.users) || '/' || " +
      "(select string_agg(id, ',' order by id) from storage.buckets) || '/' || " +
      "(select string_agg(table_name, ',' order by table_name) from information_schema.tables where table_schema = 'public') || '/' || " +
      "(select count(*) from pg_roles where rolname = 'app_reader')"
  )

describe.skipIf(!LIVE)('panel restore, round 3 attacks, on real Postgres', () => {
  beforeAll(async () => {
    h.base = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-review-live-r3-'))
    await startAll()
    sql(S1, person('src') + `
      create role app_reader nologin;
      create table public.p(id int); insert into public.p values (1);
      grant select on public.p to app_reader;
      select lo_from_bytea(0, 'hello');
    `)
    sql(S2, person('src2') + `
      create schema "x$smbt$";
      create table "x$smbt$".t(id int); insert into "x$smbt$".t values (7);
      grant usage on schema "x$smbt$" to authenticated;
      alter default privileges in schema "x$smbt$" grant select on tables to authenticated;
      create table "x$smbt$".t2(id int); insert into "x$smbt$".t2 values (8);
    `)
    for (const t of [T1, T2]) sql(t, person('tgt') + 'create table public.keepme(id int); insert into public.keepme values (42);')
  }, 600_000)

  afterAll(async () => {
    stopAll()
    await fs.rm(h.base, { recursive: true, force: true })
  })

  it('a restore that fails after a large object leaves the target exactly as it was', async () => {
    const backup = await createDatabaseBackup({ id: 'ps1', slug: S1 })
    const row = h.rows.get(backup.id) as { filePath: string }
    // Failure injection: without the roles file the GRANT to app_reader fails AFTER the wipe and
    // after the large object's own BEGIN/COMMIT in the rendered replay.
    await fs.rm(`${row.filePath}.roles.sql`, { force: true })
    const before = state(T1)
    // Measured on fac0d59: users/buckets became the source's, public.p existed, error said "Nothing was changed".
    await expect(
      restoreDatabaseBackup(backup.id, { id: 'pt1', slug: T1, status: 'active' }, { overwrite: true })
    ).rejects.toThrow()
    expect(state(T1)).toBe(before)
  }, 300_000)

  it('a full backup with a large object restores into another project', async () => {
    const backup = await createDatabaseBackup({ id: 'ps1b', slug: S1 })
    // Measured on fac0d59: fails at the default-privilege put-back, after committing the wipe.
    await restoreDatabaseBackup(backup.id, { id: 'pt1', slug: T1, status: 'active' }, { overwrite: true })
    expect(one(T1, "select string_agg(email, ',') from auth.users")).toBe('src@example.test')
    expect(one(T1, 'select count(*) from public.p')).toBe('1')
    expect(one(T1, "select has_table_privilege('app_reader', 'public.p', 'SELECT')")).toBe('t')
  }, 300_000)

  it('a project with a schema named x$smbt$ can be restored, and its data and grants come back', async () => {
    const backup = await createDatabaseBackup({ id: 'ps2', slug: S2 })
    // Measured on fac0d59: smbt-restore.script.sql:62: syntax error at or near "auth".
    await restoreDatabaseBackup(backup.id, { id: 'pt2', slug: T2, status: 'active' }, { overwrite: true })
    expect(one(T2, 'select count(*) from "x$smbt$".t')).toBe('1')
    // Like for like. `t` was created BEFORE the default privilege, so the source never granted it
    // (the source's own answer is the reference); `t2` was created after, so the default granted it.
    for (const table of ['t', 't2']) {
      const q = `select has_table_privilege('authenticated', '"x$smbt$".${table}', 'SELECT')`
      expect(one(T2, q), table).toBe(one(S2, q))
    }
    expect(one(S2, `select has_table_privilege('authenticated', '"x$smbt$".t2', 'SELECT')`)).toBe('t')
    expect(one(T2, `select has_schema_privilege('authenticated', 'x$smbt$', 'USAGE')`)).toBe('t')
    expect(one(T2, "select string_agg(email, ',') from auth.users")).toBe('src2@example.test')
  }, 300_000)
})
