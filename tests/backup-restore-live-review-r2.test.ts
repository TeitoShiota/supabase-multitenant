import { execFileSync } from 'child_process'
import { randomBytes } from 'crypto'
import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

// Reviewer attack cases, round 2, against REAL Postgres (supabase/postgres). The privilege replay
// of the default full dump only shows its failures on a real server, so these drive the real
// createDatabaseBackup + restoreDatabaseBackup with real docker; only the panel's own database is
// an in-memory map. They start four containers, so they only run with SMT_RESTORE_LIVE=1 (hold the
// preview lock: `flock <lock> env SMT_RESTORE_LIVE=1 npx vitest run tests/backup-restore-live-review-r2.test.ts`).
//
// Classes:
//  - the dump names a role the target cluster does not have (a GRANT, a DEFAULT ACL FOR ROLE):
//    roles are cluster-wide, the panel restore never applies the roles file, so the replay fails;
//  - restoring a project's own backup over itself when an app schema has default privileges: the
//    script saved them by schema oid, --clean dropped and recreated the schema, the oid is gone;
//  - the target's default privileges are put back AFTER the dump's own were replayed, so a source
//    that had revoked anon's default access gets it back for every table created after the restore.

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

const tag = `r2${process.pid}`
const S1 = `smtrev-${tag}-s1` // custom role + schema default ACL
const T1 = `smtrev-${tag}-t1`
const S2 = `smtrev-${tag}-s2` // hardened default privileges only
const T2 = `smtrev-${tag}-t2`
const ALL = [S1, T1, S2, T2]

const docker = (args: string[], input?: string) =>
  execFileSync('docker', args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 120_000 })
const sql = (slug: string, text: string) =>
  docker(['exec', '-i', `${slug}-db`, 'psql', '-X', '-q', '-U', 'supabase_admin', '-d', 'supabase_multitenant', '-v', 'ON_ERROR_STOP=1'], text)
const one = (slug: string, query: string) =>
  docker(['exec', `${slug}-db`, 'psql', '-X', '-tA', '-U', 'supabase_admin', '-d', 'supabase_multitenant', '-c', query]).trim()

// What GoTrue and storage-api migrations create in a real project (the bare image lacks them).
const PLATFORM = `
create table if not exists auth.identities(id text, user_id uuid references auth.users(id) on delete cascade, provider text, primary key (provider, id));
create schema if not exists storage authorization supabase_storage_admin;
create table if not exists storage.buckets(id text primary key, name text);
create table if not exists storage.objects(id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets(id), name text);
grant all on auth.identities to postgres; grant all on storage.buckets, storage.objects to postgres;
insert into auth.users(id, instance_id, aud, role, email)
  values (gen_random_uuid(), '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'one@example.test');
insert into storage.buckets(id, name) values ('b1', 'b1');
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
        // Ready only once the init scripts are done and supabase_admin can query.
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

describe.skipIf(!LIVE)('panel restore of the default full dump on real Postgres', () => {
  beforeAll(async () => {
    h.base = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-review-live-'))
    await startAll()
    sql(S1, `
      create role app_reader nologin;
      create schema app;
      grant usage on schema app to authenticated;
      alter default privileges in schema app grant select on tables to authenticated;
      create table app.t(id int primary key);
      insert into app.t values (1), (2);
      grant select on app.t to app_reader;
    `)
    sql(S2, `
      create table public.p(id int primary key);
      insert into public.p values (1);
      alter default privileges for role postgres in schema public revoke all on tables from anon;
      alter default privileges for role supabase_admin in schema public revoke all on tables from anon;
    `)
  }, 600_000)

  afterAll(async () => {
    stopAll()
    await fs.rm(h.base, { recursive: true, force: true })
  })

  it('a source that granted a table to its own role restores into another project, users kept', async () => {
    const backup = await createDatabaseBackup({ id: 'ps1', slug: S1 })
    await restoreDatabaseBackup(backup.id, { id: 'pt1', slug: T1, status: 'active' }, { overwrite: true })
    expect(one(T1, 'select count(*) from app.t')).toBe('2')
    expect(one(T1, "select has_table_privilege('authenticated', 'app.t', 'SELECT')")).toBe('t')
    expect(one(T1, 'select count(*) from auth.users')).toBe('1')
  }, 300_000)

  it('the target defaults do not override the hardened defaults the source had (anon gets no new tables)', async () => {
    const backup = await createDatabaseBackup({ id: 'ps2', slug: S2 })
    await restoreDatabaseBackup(backup.id, { id: 'pt2', slug: T2, status: 'active' }, { overwrite: true })
    // Source: 0. Measured on HEAD: 8 (the target's Supabase defaults re-applied after the replay).
    const anonDefaults = (slug: string) =>
      one(slug, `select count(*) from pg_default_acl d, aclexplode(d.defaclacl) a
        where d.defaclnamespace = 'public'::regnamespace and d.defaclobjtype = 'r' and a.grantee = 'anon'::regrole`)
    expect(anonDefaults(T2)).toBe(anonDefaults(S2))
    // Like for like: a table created AFTER the defaults were hardened, in source and target. The
    // first version compared the new target table with the source's `p`, which was created BEFORE
    // the hardening and keeps anon's SELECT ('t') whatever the restore does: that line contradicted
    // the assertion above it (equal anon default counts) and could never pass.
    sql(S2, 'create table public.after_restore(id int)')
    sql(T2, 'create table public.after_restore(id int)')
    expect(one(S2, "select has_table_privilege('anon', 'public.after_restore', 'SELECT')")).toBe('f')
    expect(one(T2, "select has_table_privilege('anon', 'public.after_restore', 'SELECT')")).toBe('f')
    // The table that existed in the dump keeps exactly what the dump said about it.
    expect(one(T2, "select has_table_privilege('anon', 'public.p', 'SELECT')")).toBe(
      one(S2, "select has_table_privilege('anon', 'public.p', 'SELECT')")
    )
  }, 300_000)

  it('restoring a project with app-schema default privileges over itself succeeds and keeps its users', async () => {
    const backup = await createDatabaseBackup({ id: 'ps1', slug: S1 })
    await restoreDatabaseBackup(backup.id, { id: 'ps1', slug: S1, status: 'active' }, { overwrite: true })
    expect(one(S1, 'select count(*) from app.t')).toBe('2')
    expect(one(S1, 'select count(*) from auth.users')).toBe('1')
    sql(S1, 'create table app.after_restore(id int)')
    expect(one(S1, "select has_table_privilege('authenticated', 'app.after_restore', 'SELECT')")).toBe('t')
  }, 300_000)

  // Failure injection (a step fails halfway): the backup names a role the target lacks and its roles
  // file is gone, so the replay fails AFTER the wipe step. Nothing may have changed.
  it('a restore that fails halfway leaves the target exactly as it was (users, buckets, tables, role)', async () => {
    const backup = await createDatabaseBackup({ id: 'ps1', slug: S1 })
    const row = h.rows.get(backup.id) as { filePath: string }
    await fs.rm(`${row.filePath}.roles.sql`, { force: true })
    sql(T2, 'insert into public.p values (42) on conflict do nothing')
    const state = () =>
      one(T2, "select (select count(*) from auth.users) || '/' || (select count(*) from storage.buckets) || '/' || (select count(*) from public.p)")
    const before = state()
    await expect(
      restoreDatabaseBackup(backup.id, { id: 'pt2', slug: T2, status: 'active' }, { overwrite: true })
    ).rejects.toThrow(/app_reader|Nothing was changed/)
    expect(state()).toBe(before)
    expect(one(T2, "select count(*) from pg_roles where rolname = 'app_reader'")).toBe('0')
    expect(one(T2, "select count(*) from pg_namespace where nspname = 'app'")).toBe('0')
  }, 300_000)
})
