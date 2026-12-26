// Applies the two control-plane RLS files, in order, to a FRESH database on a REAL Postgres and
// probes the sign-in role (smbt_auth) against the tenant role (smbt_app). Skipped unless
// TEST_DATABASE_URL points at a throw-away server (see docs/TESTING.md); the user needs CREATEDB and
// CREATEROLE, which the CI superuser has.
//
// Why a database of its own, and renamed roles: the bug this guards against (a policy naming
// `smbt_auth` before the file created it) only shows when the role does not exist yet. Roles live at
// cluster level, so on a shared server the real names would already exist from an earlier run and the
// test could never fail. Each run therefore builds a new database, rewrites the two role names to
// unique ones, and drops both again. Other test files and other runs are never touched.
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { promisify } from 'node:util'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const run = promisify(execFile)
const url = process.env.TEST_DATABASE_URL
const d = url ? describe : describe.skip

const root = path.resolve(__dirname, '..')
const prismaBin = path.join(root, 'node_modules', '.bin', 'prisma')
const FILES = ['2026-09-25-control-plane-rls.sql', '2026-09-26-auth-boundary.sql']

class Rollback extends Error {}

d('control-plane RLS files on a fresh database', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let admin: any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any
  let scratch: string
  let dbUrl: string

  const tag = randomUUID().replace(/-/g, '').slice(0, 12)
  const dbName = `smt_rls_${tag}`
  const authRole = `smbt_auth_${tag}`
  const appRole = `smbt_app_${tag}`
  const id = (name: string) => `${name}-${tag}`

  const renamed = async (file: string) => {
    const sql = (await readFile(path.join(root, 'prisma', 'rls', file), 'utf8'))
      .replace(/\bsmbt_auth\b/g, authRole)
      .replace(/\bsmbt_app\b/g, appRole)
    return sql
  }
  const applyFile = async (file: string) => {
    const target = path.join(scratch, file)
    await writeFile(target, await renamed(file))
    await run(prismaBin, ['db', 'execute', '--url', dbUrl, '--file', target], { cwd: root })
  }
  const applyAll = async () => {
    for (const f of FILES) await applyFile(f)
  }

  /** Run one statement as `role` (optionally acting for `user`), then roll back whatever it did. */
  const as = async (role: string, sql: string, user?: string) => {
    let out: { rows?: unknown[]; error?: string } = {}
    try {
      await db.$transaction(async (tx: typeof db) => {
        await tx.$executeRawUnsafe(`set local role ${role}`)
        if (user) await tx.$executeRawUnsafe(`select set_config('app.user_id', '${user}', true)`)
        try {
          // A failing statement aborts the transaction; the savepoint keeps the error catchable.
          await tx.$executeRawUnsafe('savepoint probe')
          out = { rows: (await tx.$queryRawUnsafe(sql)) as unknown[] }
        } catch (e) {
          out = { error: String((e as Error).message) }
        }
        throw new Rollback()
      })
    } catch (e) {
      if (!(e instanceof Rollback)) throw e
    }
    return out
  }
  const denied = async (role: string, sql: string) => {
    const r = await as(role, sql)
    expect(r.error, sql).toMatch(/permission denied/)
  }
  const reachable = async (role: string, sql: string) => {
    const r = await as(role, sql)
    expect(r.error, sql).toBeUndefined()
  }

  beforeAll(async () => {
    const { PrismaClient } = await import('@prisma/client')
    admin = new PrismaClient({ datasources: { db: { url } } })
    await admin.$executeRawUnsafe(`create database "${dbName}"`)
    const u = new URL(url as string)
    u.pathname = `/${dbName}`
    dbUrl = u.toString()
    scratch = await mkdtemp(path.join(tmpdir(), 'smt-rls-'))
    await run(prismaBin, ['db', 'push', '--skip-generate'], {
      cwd: root,
      env: { ...process.env, DATABASE_URL: dbUrl },
    })
    db = new PrismaClient({ datasources: { db: { url: dbUrl } } })

    // The files in order, once. Fails right here with `role ... does not exist` if the sign-in role
    // is created after the first statement that names it.
    await applyAll()

    // Three people: a and b share an organization, c is alone in another one.
    for (const n of ['a', 'b', 'c']) {
      await db.user.create({ data: { id: id(n), email: `${n}-${tag}@x.dk`, password: 'x' } })
    }
    for (const [o, owner] of [['org1', 'a'], ['org2', 'c']]) {
      await db.organization.create({ data: { id: id(o), name: o, slug: id(o), ownerId: id(owner) } })
    }
    for (const [o, u2] of [['org1', 'a'], ['org1', 'b'], ['org2', 'c']]) {
      await db.organizationMember.create({ data: { organizationId: id(o), userId: id(u2), role: 'owner' } })
    }
    await db.account.create({
      data: { userId: id('a'), type: 'oauth', provider: 'p', providerAccountId: id('acc') },
    })
    await db.session.create({
      data: { userId: id('a'), sessionToken: id('sess'), expires: new Date(Date.now() + 60_000) },
    })
    await db.loginThrottle.create({ data: { key: id('throttle'), attempts: 1, windowStart: new Date() } })
    await db.panelSettings.create({ data: { key: id('setting'), value: 'v' } })
  }, 120_000)

  afterAll(async () => {
    try {
      await db?.$disconnect()
      if (admin) {
        await admin.$executeRawUnsafe(`drop database if exists "${dbName}" with (force)`)
        // Grants lived in the dropped database only, so nothing is left to block dropping the roles.
        await admin.$executeRawUnsafe(`drop role if exists ${authRole}`)
        await admin.$executeRawUnsafe(`drop role if exists ${appRole}`)
      }
    } finally {
      await admin?.$disconnect()
      if (scratch) await rm(scratch, { recursive: true, force: true })
    }
  }, 60_000)

  it('creates both roles as nologin', async () => {
    const rows = (await db.$queryRawUnsafe(
      `select rolname, rolcanlogin from pg_roles where rolname in ('${authRole}', '${appRole}') order by rolname`,
    )) as { rolname: string; rolcanlogin: boolean }[]
    expect(rows).toEqual([
      { rolname: appRole, rolcanlogin: false },
      { rolname: authRole, rolcanlogin: false },
    ])
  })

  it('the role is created before the first statement that names it', async () => {
    const sql = (await readFile(path.join(root, 'prisma', 'rls', FILES[1]), 'utf8')).replace(/--.*$/gm, '')
    const created = sql.search(/create role smbt_auth\b/)
    const firstUse = sql.search(/\bto smbt_auth\b|\bfrom smbt_auth\b/)
    expect(created).toBeGreaterThan(-1)
    expect(created).toBeLessThan(firstUse)
  })

  it('can be applied a second time (both files are re-runnable)', async () => {
    await applyAll()
    await reachable(authRole, 'select 1 from users limit 1')
  }, 60_000)

  describe('smbt_auth (sign-in)', () => {
    it.each(['users', 'accounts', 'sessions', 'verification_tokens', 'password_reset_tokens', 'login_throttles', 'panel_settings'])(
      'reaches %s',
      async (t) => reachable(authRole, `select * from ${t}`),
    )

    it('sees every account, since it runs before an identity exists', async () => {
      const r = await as(authRole, `select id from users where id in ('${id('a')}','${id('b')}','${id('c')}')`)
      expect(r.rows).toHaveLength(3)
    })

    it('reads and writes the credential rows of the run, and the throttle row', async () => {
      expect((await as(authRole, `select id from accounts where "userId" = '${id('a')}'`)).rows).toHaveLength(1)
      expect((await as(authRole, `select id from sessions where "userId" = '${id('a')}'`)).rows).toHaveLength(1)
      expect((await as(authRole, `update users set name = 'n' where id = '${id('a')}' returning id`)).rows).toHaveLength(1)
      expect(
        (await as(authRole, `update login_throttles set attempts = 2 where key = '${id('throttle')}' returning key`)).rows,
      ).toHaveLength(1)
    })

    it.each([
      'organizations',
      'organization_members',
      'projects',
      'project_env_vars',
      'project_backups',
      'project_function_secrets',
      'invitations',
      'custom_roles',
      'audit_logs',
      'team_members',
    ])('is denied %s', async (t) => denied(authRole, `select * from ${t}`))
  })

  describe('smbt_app (acting for a signed-in user)', () => {
    it.each(['accounts', 'sessions', 'verification_tokens', 'password_reset_tokens', 'login_throttles', 'team_members'])(
      'is denied %s',
      async (t) => denied(appRole, `select * from ${t}`),
    )

    it('sees itself and the people it shares an organization with, not strangers', async () => {
      const r = await as(
        appRole,
        `select id from users where id in ('${id('a')}','${id('b')}','${id('c')}') order by id`,
        id('a'),
      )
      expect((r.rows as { id: string }[]).map((x) => x.id)).toEqual([id('a'), id('b')])
    })

    it('sees nothing in users when no user is declared (fails closed)', async () => {
      expect((await as(appRole, `select id from users where id like '%-${tag}'`)).rows).toHaveLength(0)
    })

    it('cannot create or rewrite a user: users has no write policy for it', async () => {
      const ins = await as(
        appRole,
        `insert into users (id, email, role, disabled, "createdAt", "updatedAt") values ('${id('z')}', 'z-${tag}@x.dk', 'member', false, now(), now()) returning id`,
        id('a'),
      )
      expect(ins.error).toMatch(/row-level security|permission denied/)
      const upd = await as(appRole, `update users set name = 'x' where id = '${id('b')}' returning id`, id('a'))
      expect(upd.error ?? upd.rows).toSatisfy((v: unknown) => (Array.isArray(v) ? v.length === 0 : true))
    })

    it('still scopes tenant tables to the declared user', async () => {
      const r = await as(
        appRole,
        `select id from organizations where id in ('${id('org1')}','${id('org2')}')`,
        id('a'),
      )
      expect((r.rows as { id: string }[]).map((x) => x.id)).toEqual([id('org1')])
    })
  })
})
