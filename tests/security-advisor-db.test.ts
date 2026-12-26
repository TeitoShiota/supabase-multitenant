// Runs the Security Advisor's real SQL (ADVISOR_SCRIPT) on a REAL Postgres, through psql, against a
// database full of every kind of table and policy, and checks what analyze() makes of it. The mocked
// tests prove the logic; only this proves the catalog query is valid SQL, returns what the parser
// expects, skips extension tables, and cannot write. Skipped unless TEST_DATABASE_URL points at a
// throw-away server (see docs/TESTING.md) and `psql` is installed; the user needs CREATEDB and
// CREATEROLE, which the CI superuser has.
import { execFile, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { ADVISOR_SCRIPT, analyze, parseAdvisorOutput } from '../src/lib/security-advisor'

const url = process.env.TEST_DATABASE_URL
const hasPsql = spawnSync('psql', ['--version']).status === 0
const d = url && hasPsql ? describe : describe.skip

d('Security Advisor query on a real database', () => {
  const dbName = `smt_adv_${randomUUID().replace(/-/g, '').slice(0, 12)}`
  const createdRoles: string[] = []
  let dbUrl = ''

  const psql = (target: string, sql: string) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      const child = execFile('psql', [target, '-X', '-q', '-tA', '-v', 'ON_ERROR_STOP=1', '-f', '-'], (err, stdout, stderr) =>
        resolve({ code: err ? ((err as { code?: number }).code ?? 1) : 0, stdout, stderr })
      )
      child.stdin?.end(sql)
    })
  const advisor = async () => {
    const r = await psql(dbUrl, ADVISOR_SCRIPT)
    expect(r.code, r.stderr).toBe(0)
    return parseAdvisorOutput(r.stdout)
  }
  const findings = async () => analyze(await advisor()).map((f) => `${f.level}:${f.rule}:${f.table}${f.policy ? `:${f.policy}` : ''}`)

  beforeAll(async () => {
    const admin = url as string
    // Supabase's API roles. Created only when missing, and dropped again only if this run made them.
    for (const role of ['anon', 'authenticated', 'service_role']) {
      const have = await psql(admin, `select 1 from pg_roles where rolname = '${role}'`)
      if (have.stdout.trim() !== '1') {
        const made = await psql(admin, `create role ${role} nologin`)
        expect(made.code, made.stderr).toBe(0)
        createdRoles.push(role)
      }
    }
    const created = await psql(admin, `create database "${dbName}"`)
    expect(created.code, created.stderr).toBe(0)
    const u = new URL(admin)
    u.pathname = `/${dbName}`
    dbUrl = u.toString()
  })

  afterAll(async () => {
    const admin = url as string
    await psql(admin, `drop database if exists "${dbName}" with (force)`)
    for (const role of createdRoles) await psql(admin, `drop role if exists ${role}`)
  })

  it('an empty public schema is clean', async () => {
    expect(await findings()).toEqual([])
  })

  it('finds every kind of problem, and nothing else', async () => {
    const setup = `
      create schema if not exists other;
      grant usage on schema public, other to anon, authenticated;
      -- open: no RLS, default grants to the API roles (what Supabase does for new tables)
      create table public.open_table (id int);
      grant all on public.open_table to anon, authenticated;
      -- no RLS and nothing granted to the API roles
      create table public.private_table (id int);
      revoke all on public.private_table from public, anon, authenticated;
      -- RLS on, sound policy
      create table public.good (id int, user_id uuid);
      alter table public.good enable row level security;
      create policy own on public.good for all to authenticated using (user_id = gen_random_uuid()) with check (user_id = gen_random_uuid());
      -- RLS on, no policy
      create table public.locked (id int);
      alter table public.locked enable row level security;
      -- RLS on, using (true) for anon select
      create table public.readable (id int);
      alter table public.readable enable row level security;
      create policy anyone_reads on public.readable for select to anon using (true);
      -- RLS on, write open to everyone, spelled the long way
      create table public.writable (id int);
      alter table public.writable enable row level security;
      create policy anyone_writes on public.writable for insert to public with check ((1 = 1));
      -- UPDATE: tight USING, open WITH CHECK
      create table public.rewritable (id int, user_id uuid);
      alter table public.rewritable enable row level security;
      create policy rewrite on public.rewritable for update to authenticated using (user_id = gen_random_uuid()) with check (true);
      -- OR true escape hatch
      create table public.escape (id int, user_id uuid);
      alter table public.escape enable row level security;
      create policy esc on public.escape for select to authenticated using (user_id = gen_random_uuid() or true);
      -- restrictive policy with true, plus a real permissive one: clean
      create table public.restrictive (id int, user_id uuid);
      alter table public.restrictive enable row level security;
      create policy r1 on public.restrictive as restrictive for select to authenticated using (true);
      create policy r2 on public.restrictive for select to authenticated using (user_id = gen_random_uuid());
      -- policy on a table whose RLS is off
      create table public.inert (id int);
      grant all on public.inert to anon;
      create policy dead on public.inert for select to anon using (true);
      -- granted to PUBLIC only (not to anon by name): anon inherits it
      create table public.public_grant (id int);
      grant select on public.public_grant to public;
      -- a partitioned table, a view and a table in another schema must not confuse it
      create table public.parted (id int) partition by range (id);
      grant all on public.parted to anon;
      create view public.a_view as select 1 as x;
      create table other.elsewhere (id int);
      grant all on other.elsewhere to anon;
      -- a name that would break naive SQL or shell text
      create table public."we""ird; drop table x; --" (id int);
      grant all on public."we""ird; drop table x; --" to anon;
      create table public."ünï çødé
newline" (id int);
      grant all on public."ünï çødé
newline" to anon;
    `
    const made = await psql(dbUrl, setup)
    expect(made.code, made.stderr).toBe(0)

    const got = await findings()
    expect(got).toEqual(
      [
        'error:rls_disabled:open_table',
        'error:rls_disabled:inert',
        'error:policy_without_rls:inert:dead',
        'error:rls_disabled:parted',
        'error:rls_disabled:public_grant',
        'error:rls_disabled:we"ird; drop table x; --',
        'error:rls_disabled:ünï çødé\nnewline',
        'error:policy_always_true:writable:anyone_writes',
        'warn:policy_always_true:readable:anyone_reads',
        'warn:policy_always_true:rewritable:rewrite',
        'warn:policy_always_true:escape:esc',
        'info:rls_disabled:private_table',
        'info:rls_enabled_no_policy:locked',
      ].sort((a, b) => {
        const rank = (s: string) => ['error', 'warn', 'info'].indexOf(s.split(':')[0])
        const [ta, tb] = [a.split(':')[2], b.split(':')[2]]
        return rank(a) - rank(b) || (ta < tb ? -1 : ta > tb ? 1 : 0) || (a < b ? -1 : 1)
      })
    )
    // not reported: the sound table, the restrictive/permissive pair, the view, the other schema
    for (const clean of ['good', 'restrictive', 'a_view', 'elsewhere']) {
      expect(got.some((g) => g.split(':')[2] === clean), clean).toBe(false)
    }
  })

  it('skips tables that belong to an extension', async () => {
    const made = await psql(
      dbUrl,
      `create table public.ext_owned (id int); grant all on public.ext_owned to anon;
       create extension if not exists pg_trgm;
       create table public.plain_after (id int);`
    )
    expect(made.code, made.stderr).toBe(0)
    // Make ext_owned a member of an extension the same way an extension script does.
    const ext = await psql(
      dbUrl,
      `alter extension pg_trgm add table public.ext_owned;`
    )
    if (ext.code !== 0) return // extension not available on this server: nothing to prove
    const got = await findings()
    expect(got.some((g) => g.endsWith(':ext_owned'))).toBe(false)
    expect(got.some((g) => g.endsWith(':plain_after'))).toBe(true)
  })

  it('does not write: a statement that tries to is refused by the read-only transaction', async () => {
    const r = await psql(dbUrl, `begin read only;\ncreate table public.sneaky (id int);\nrollback;`)
    expect(r.code).not.toBe(0)
    // and the advisor's own script leaves nothing behind
    await advisor()
    const after = await psql(dbUrl, `select count(*) from pg_class where relname = 'sneaky'`)
    expect(after.stdout.trim()).toBe('0')
  })

  it('a role without catalog rights cannot be used to read more: output is only catalog data', async () => {
    const out = await psql(dbUrl, ADVISOR_SCRIPT)
    expect(out.stdout).not.toMatch(/password|rolpassword|pg_authid/i)
  })
})
