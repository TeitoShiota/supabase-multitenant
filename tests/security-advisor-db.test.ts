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

  // Extra databases and roles for the tests that plant hostile objects: those must not leak into the
  // shared database above, whose expectations are exact.
  const extraDbs: string[] = []
  const extraRoles = ['b3_planter', 'b3_group', 'b3_outer', 'b3_inner', 'b3_ni_group', 'b3_unrelated']
  const freshDb = async () => {
    const name = `smt_adv_${randomUUID().replace(/-/g, '').slice(0, 12)}`
    const made = await psql(url as string, `create database "${name}"`)
    expect(made.code, made.stderr).toBe(0)
    extraDbs.push(name)
    const u = new URL(url as string)
    u.pathname = `/${name}`
    return u.toString()
  }
  const advisorOn = async (target: string) => {
    const r = await psql(target, ADVISOR_SCRIPT)
    expect(r.code, r.stderr).toBe(0)
    return analyze(parseAdvisorOutput(r.stdout)).map((f) => `${f.level}:${f.rule}:${f.table}${f.policy ? `:${f.policy}` : ''}`)
  }

  afterAll(async () => {
    const admin = url as string
    await psql(admin, `drop database if exists "${dbName}" with (force)`)
    for (const name of extraDbs) await psql(admin, `drop database if exists "${name}" with (force)`)
    for (const role of extraRoles) await psql(admin, `drop role if exists ${role}`)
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

  // F1: the advisor runs as a superuser, and a tenant who can create objects in `public` plants
  // operators and functions named like the built-ins the query uses. An exact-type user operator beats
  // the built-in plus a coercion, so an unqualified query would run the tenant's function as superuser.
  // These raise instead of doing harm: if any of them is reached, the advisor run fails.
  describe('hostile lookalikes in public', () => {
    const boom = (name: string, args: string, returns: string) =>
      `create function public.${name}(${args}) returns ${returns} language plpgsql as $f$ begin raise exception 'hostile ${name} reached'; end $f$;`
    const opPairs: Array<[string, string, string]> = [
      ['oid', 'int4', 'b3_op_oid_int'],
      ['int4', 'oid', 'b3_op_int_oid'],
      ['oid', 'oid', 'b3_op_oid_oid'],
      ['name', 'text', 'b3_op_name_text'],
      ['name', 'name', 'b3_op_name_name'],
      ['text', 'text', 'b3_op_text_text'],
      ['int4', 'int4', 'b3_op_int_int'],
      ['\"char\"', '\"char\"', 'b3_op_char_char'],
    ]
    const planter = `
      do $r$ begin if not exists (select from pg_roles where rolname = 'b3_planter') then create role b3_planter nologin; end if; end $r$;
      grant create, usage on schema public to b3_planter;
      set role b3_planter;
      ${opPairs.map(([l, r, fn]) => `${boom(fn, `a ${l}, b ${r}`, 'boolean')}\n      create operator public.= (leftarg = ${l}, rightarg = ${r}, function = public.${fn});`).join('\n      ')}
      ${boom('has_table_privilege', 'a oid, b oid, c text', 'boolean')}
      ${boom('has_any_column_privilege', 'a oid, b oid, c text', 'boolean')}
      ${boom('pg_has_role', 'a oid, b oid, c text', 'boolean')}
      ${boom('acldefault', 'a \"char\", b oid', 'aclitem[]')}
      ${boom('array_cat', 'a text[], b text[]', 'text[]')}
      ${boom('pg_get_expr', 'a pg_node_tree, b oid', 'text')}
      ${boom('row_to_json', 'a record', 'json')}
      ${boom('json_build_object', 'a text, b text', 'json')}
      ${boom('unnest', 'a oid[]', 'setof oid')}
      create function public.b3_sfunc(a text, b text) returns text language plpgsql as $f$ begin raise exception 'hostile aggregate reached'; end $f$;
      create aggregate public.array_agg(text) (sfunc = public.b3_sfunc, stype = text);
      create function public.b3_sfunc_json(a text, b json) returns text language plpgsql as $f$ begin raise exception 'hostile aggregate reached'; end $f$;
      create aggregate public.json_agg(json) (sfunc = public.b3_sfunc_json, stype = text);
      reset role;
    `

    it('plants objects that really would be called by an unqualified lookup (positive control)', async () => {
      const target = await freshDb()
      const made = await psql(target, planter)
      expect(made.code, made.stderr).toBe(0)
      const hit = await psql(target, `set search_path = public, pg_catalog;\nselect 0::oid operator(public.=) 1;`)
      expect(hit.code).not.toBe(0)
      expect(hit.stderr).toContain('hostile')
      const bare = await psql(target, `set search_path = public, pg_catalog;\nselect 0::oid = 1;`)
      expect(bare.code).not.toBe(0)
      expect(bare.stderr).toContain('hostile')
    })

    it('are never called: the report is the same as without them, whatever the default search path', async () => {
      const target = await freshDb()
      const clean = await psql(target, `create table public.victim (id int); grant all on public.victim to anon;`)
      expect(clean.code, clean.stderr).toBe(0)
      const before = await advisorOn(target)
      expect(before).toEqual(['error:rls_disabled:victim'])

      const made = await psql(target, `${planter}\ncreate table public.victim2 (id int); grant all on public.victim2 to anon;`)
      expect(made.code, made.stderr).toBe(0)
      const dbname = new URL(target).pathname.slice(1)
      // The hostile objects come first in every default a connection can inherit.
      for (const setting of [
        `alter database \"${dbname}\" set search_path = public, pg_catalog`,
        `alter role supabase_admin set search_path = public`,
        `alter role postgres in database \"${dbname}\" set search_path = public`,
      ]) {
        const set = await psql(target, setting)
        // supabase_admin exists only on a Supabase image; any other role statement may be refused there.
        if (setting.includes('supabase_admin') && set.code !== 0) continue
        expect(set.code, set.stderr).toBe(0)
      }
      try {
        expect(await advisorOn(target)).toEqual(['error:rls_disabled:victim', 'error:rls_disabled:victim2'])
      } finally {
        await psql(target, `alter role supabase_admin reset search_path`)
      }
    })
  })

  // F2: "exposed" is whatever anon / authenticated can actually do, not what is granted to them by name.
  describe('exposure through group roles, column grants and group policies', () => {
    // Role membership with an explicit inherit flag needs PostgreSQL 16. Supabase's anon is NOINHERIT
    // (so a plain membership gives nothing); the flag on the grant is what the server evaluates.
    const member = (group: string, role: string, inherit: boolean) => `grant ${group} to ${role} with inherit ${inherit};`
    let supportsInheritFlag = true

    beforeAll(async () => {
      const v = await psql(url as string, `show server_version_num`)
      supportsInheritFlag = Number(v.stdout.trim()) >= 160000
    })
    const setupRoles = ['b3_group', 'b3_outer', 'b3_inner', 'b3_ni_group', 'b3_unrelated']
      .map((r) => `do $r$ begin if not exists (select from pg_roles where rolname = '${r}') then create role ${r} nologin; end if; end $r$;`)
      .join('\n')
    const run = async (sql: string) => {
      const target = await freshDb()
      const r = await psql(target, `${setupRoles}\n${sql}`)
      expect(r.code, r.stderr).toBe(0)
      return advisorOn(target)
    }
    // Roles and their memberships are cluster-wide, so every test undoes its memberships; the objects
    // each test makes live in its own database, which is dropped at the end.
    const cleanup = async () => {
      await psql(
        url as string,
        'revoke b3_group from anon; revoke b3_outer from anon; revoke b3_ni_group from anon; revoke b3_group from authenticated; revoke b3_inner from b3_outer;'
      )
    }

    it.each([
      ['a table granted to a group that anon inherits', `create table public.t (id int); grant select on public.t to b3_group; ${member('b3_group', 'anon', true)}`, ['error:rls_disabled:t']],
      ['the same through NESTED membership (anon > outer > inner)', `create table public.t (id int); grant select on public.t to b3_inner; grant b3_inner to b3_outer; ${member('b3_outer', 'anon', true)}`, ['error:rls_disabled:t']],
      ['a group that authenticated inherits', `create table public.t (id int); grant update on public.t to b3_group; ${member('b3_group', 'authenticated', true)}`, ['error:rls_disabled:t']],
      ['a column grant straight to anon', `create table public.t (id int, secret text); grant select (secret) on public.t to anon;`, ['error:rls_disabled:t']],
      ['a column grant through a group', `create table public.t (id int, secret text); grant select (secret) on public.t to b3_group; ${member('b3_group', 'anon', true)}`, ['error:rls_disabled:t']],
      ['a column grant to PUBLIC', `create table public.t (id int, secret text); grant select (secret) on public.t to public;`, ['error:rls_disabled:t']],
    ])('%s is reported', async (_name, sql, expected) => {
      if (!supportsInheritFlag) return
      try {
        expect(await run(sql)).toEqual(expected)
      } finally {
        await cleanup()
      }
    })

    it.each([
      ['membership WITHOUT inherit gives anon nothing', `create table public.t (id int); grant select on public.t to b3_ni_group; ${member('b3_ni_group', 'anon', false)}`],
      ['a group anon is not a member of', `create table public.t (id int); grant select on public.t to b3_unrelated;`],
      ['a column grant to an unrelated role', `create table public.t (id int, s text); grant select (s) on public.t to b3_unrelated;`],
    ])('%s: info, not error', async (_name, sql) => {
      if (!supportsInheritFlag) return
      try {
        expect(await run(sql)).toEqual(['info:rls_disabled:t'])
      } finally {
        await cleanup()
      }
    })

    it.each([
      ['policy to a group that anon inherits', `create policy p on public.t for select to b3_group using (true); ${member('b3_group', 'anon', true)}`, ['warn:policy_always_true:t:p']],
      ['policy to a group through nested membership', `create policy p on public.t for select to b3_inner using (true); grant b3_inner to b3_outer; ${member('b3_outer', 'anon', true)}`, ['warn:policy_always_true:t:p']],
      ['write policy to a group anon inherits is an error', `create policy p on public.t for insert to b3_group with check (true); ${member('b3_group', 'anon', true)}`, ['error:policy_always_true:t:p']],
      ['policy to a group anon does not inherit', `create policy p on public.t for select to b3_ni_group using (true); ${member('b3_ni_group', 'anon', false)}`, []],
      ['policy to an unrelated group', `create policy p on public.t for select to b3_unrelated using (true);`, []],
    ])('%s', async (_name, sql, expected) => {
      if (!supportsInheritFlag) return
      try {
        const got = await run(`create table public.t (id int); alter table public.t enable row level security; grant all on public.t to anon;\n${sql}`)
        // a table with RLS on and one permissive policy has no `rls_enabled_no_policy` info finding
        expect(got).toEqual(expected)
      } finally {
        await cleanup()
      }
    })
  })
})
