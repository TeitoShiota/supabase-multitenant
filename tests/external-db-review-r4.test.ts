import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  registerTenantOnPooler,
  syncExternalDb,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { MetadataModel } from './helpers/pooler-metadata'

/**
 * Reviewer attack cases, round 4, for external database access (#164).
 *
 * Class: "turning external access on changes what the project's OWN roles may do". Registration
 * runs on every deploy and every sync. To make `supabase db push` work it may give the `postgres`
 * role CREATE on the project database and on schema `public`, which is all db push needs (measured:
 * supabase CLI 2.122.1 pushes a migration that creates a table, an identity column, a function and
 * a new schema with exactly those two grants). It must not touch the privileges of `anon`,
 * `authenticated` or `service_role`, re-grant objects the tenant already has, or change default
 * privileges: a tenant who revoked `anon`'s access to a table, or EXECUTE on a security-definer
 * function, gets it back on the next deploy/sync otherwise. Measured live on supabase/postgres
 * 17.6.1.136 with the exact statements registration sends at 2c8bac9: before registration
 * `anon_select_secrets=false anon_exec_admin_reset=false`, after it both `true`; with the minimal
 * grant both stay `false` and db push still succeeds.
 *
 * The fake records every statement sent to the project's database.
 */
class FakeHost {
  meta = new MetadataModel()
  containers = new Map<string, { running: boolean; labels: Record<string, string>; args: string[] }>()
  networks = new Set<string>()
  joined = new Set<string>()
  relayNet = new Map<string, string>()
  dbEnv = new Map<string, string[]>()
  dbMissing = new Set<string>()
  tenants = new Map<string, unknown>()
  calls: Array<{ command: string; args: string[]; input?: string }> = []
  failJoinFor = new Set<string>()
  apiStatusOverride: number | null = null
  apiUnreachable = false
  unhealthy = false
  dockerDown = false
  puts = 0
  psql: Array<{ container: string; database: string; sql: string }> = []
  /** `<container>/<database>` pairs where postgres has CREATE on the database / on schema public. */
  dbCreate = new Set<string>()
  publicCreate = new Set<string>()

  private applySql(container: string, database: string, sql: string): CommandResult {
    const key = `${container}/${database}`
    const has = (set: Set<string>) => (set.has(key) ? 't\n' : 'f\n')
    // Probes (any shape the implementation may use).
    if (/^\s*\n?\s*select\b/.test(sql) && !/\bgrant\b/.test(sql)) {
      if (/has_schema_privilege\(\s*'postgres'\s*,\s*'public'\s*,\s*'create'\s*\)/.test(sql)) {
        const db = /has_database_privilege/.test(sql) ? this.dbCreate.has(key) : true
        return { code: 0, stdout: db && this.publicCreate.has(key) ? 't\n' : 'f\n', stderr: '' }
      }
      if (/has_database_privilege\(\s*'postgres'/.test(sql)) return { code: 0, stdout: has(this.dbCreate), stderr: '' }
      return { code: 0, stdout: 'f\n', stderr: '' }
    }
    // Grants.
    if (/grant\s+(create|all)[^;]*on\s+database\s+"?[a-z0-9_]+"?\s+to\s+[^;]*\bpostgres\b/.test(sql)) this.dbCreate.add(key)
    if (/grant\s+(create|all)[^;]*on\s+schema\s+public\s+to\s+[^;]*\bpostgres\b/.test(sql)) this.publicCreate.add(key)
    return { code: 0, stdout: 'GRANT\n', stderr: '' }
  }

  run: PoolerDeps['run'] = async (command, args, options) => {
    this.calls.push({ command, args, input: options?.input })
    const ok = (stdout = ''): CommandResult => ({ code: 0, stdout, stderr: '' })
    const fail = (stderr: string): CommandResult => ({ code: 1, stdout: '', stderr })
    if (command === 'openssl') {
      const out = args[args.indexOf('-out') + 1]
      const key = args[args.indexOf('-keyout') + 1]
      await fs.writeFile(out, 'CERT')
      await fs.writeFile(key, 'KEY')
      return ok()
    }
    if (this.dockerDown) return fail('Cannot connect to the Docker daemon')
    const [sub, ...rest] = args
    switch (sub) {
      case 'image':
      case 'pull':
        return ok()
      case 'network': {
        const [verb, ...names] = rest
        if (verb === 'inspect') return this.networks.has(names[0]) ? ok() : fail('No such network')
        if (verb === 'create') {
          this.networks.add(names[0])
          return ok()
        }
        if (verb === 'connect') {
          const net = names[0]
          if (this.failJoinFor.has(net)) return fail(`network ${net} not found`)
          if (this.joined.has(net)) return fail('endpoint with name already exists in network')
          this.joined.add(net)
          this.relayNet.set(names[1], net)
          return ok()
        }
        if (verb === 'rm') {
          this.networks.delete(names[0])
          return ok()
        }
        return fail('unknown network verb')
      }
      case 'inspect': {
        const name = rest[rest.length - 1]
        if (rest.includes('--format')) {
          if (this.dbMissing.has(name)) return fail('No such object')
          return ok((this.dbEnv.get(name) ?? ['PATH=/usr/bin', 'POSTGRES_DB=supabase_multitenant']).join('\n'))
        }
        const c = this.containers.get(name)
        if (!c) return fail('No such object')
        if (rest[1].includes('Health')) return ok(this.unhealthy ? 'starting' : 'healthy')
        return ok(`${c.running}|${c.labels['smbt.managed'] ?? ''}|${c.labels['smbt.config'] ?? ''}`)
      }
      case 'ps': {
        const names = [...this.containers].filter(([, c]) => c.labels['smbt.managed'] === 'relay').map(([n]) => n)
        return ok(names.join('\n'))
      }
      case 'create':
      case 'run': {
        const name = args[args.indexOf('--name') + 1]
        if (this.containers.has(name)) return fail('Conflict. The container name is already in use')
        const labels: Record<string, string> = {}
        args.forEach((a, i) => {
          if (a === '--label') {
            const [k, v] = args[i + 1].split('=')
            labels[k] = v
          }
        })
        this.containers.set(name, { running: sub === 'run', labels, args })
        return ok('id')
      }
      case 'start': {
        const c = this.containers.get(rest[0])
        if (!c) return fail('No such container')
        c.running = true
        return ok()
      }
      case 'stop': {
        const c = this.containers.get(rest[rest.length - 1])
        if (!c) return fail('No such container')
        c.running = false
        return ok()
      }
      case 'rename': {
        const c = this.containers.get(rest[0])
        if (!c || this.containers.has(rest[1])) return fail('rename failed')
        this.containers.delete(rest[0])
        this.containers.set(rest[1], c)
        return ok()
      }
      case 'rm': {
        const gone = rest[rest.length - 1]
        if (!this.containers.has(gone)) return fail(`No such container: ${gone}`)
        this.containers.delete(gone)
        const net = this.relayNet.get(gone)
        if (net) this.joined.delete(net)
        this.relayNet.delete(gone)
        return ok()
      }
      case 'exec': {
        if (rest.includes('pg_isready')) return ok()
        if (rest.includes('psql') && rest.includes('supavisor')) return this.meta.run(options?.input ?? '') ?? ok() // metadata role password alignment + identity record
        if (rest.includes('psql')) {
          const target = rest.find((a) => a.endsWith('-db')) ?? ''
          const database = rest.includes('-d') ? rest[rest.indexOf('-d') + 1] : 'postgres'
          const inlineAt = rest.findIndex((a) => a === '-c' || a === '-tAc' || a === '-Atc')
          const inline = inlineAt >= 0 ? rest[inlineAt + 1] : ''
          const sql = `${inline}\n${options?.input ?? ''}`.toLowerCase()
          this.psql.push({ container: target, database, sql })
          return this.applySql(target, database, sql)
        }
        return this.curl(options?.input ?? '')
      }
    }
    return fail(`unexpected docker ${args.join(' ')}`)
  }

  private curl(config: string): CommandResult {
    if (this.apiUnreachable) return { code: 7, stdout: '', stderr: 'curl: (7) Failed to connect' }
    const method = /request = "(\w+)"/.exec(config)?.[1]
    const url = /url = "([^"]+)"/.exec(config)?.[1] ?? ''
    const slug = url.split('/').pop() as string
    let status = 404
    if (method === 'PUT') {
      this.puts++
      const raw = /data-raw = "(.*)"$/m.exec(config)?.[1] ?? ''
      this.tenants.set(slug, JSON.parse(raw.replace(/\\"/g, '"').replace(/\\\\/g, '\\')))
      status = 201
    } else if (method === 'GET') {
      status = this.tenants.has(slug) ? 200 : 404
    } else if (method === 'DELETE') {
      status = this.tenants.delete(slug) ? 204 : 404
    }
    if (this.apiStatusOverride !== null) status = this.apiStatusOverride
    return { code: 0, stdout: `\n${status}`, stderr: '' }
  }
}

const ON = { EXTERNAL_DB_HOST: 'db.example.test' }
const tenant = (slug: string, port = '5432') => ({
  slug,
  env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: port },
})

describe('external database access: reviewer attack cases, round 4 (#164)', () => {
  let dir: string
  let host: FakeHost
  const deps = (env: Record<string, string> = ON): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })
  const dbPushWorks = (slug: string, database: string) =>
    host.dbCreate.has(`${slug}-db/${database}`) && host.publicCreate.has(`${slug}-db/${database}`)
  /** Every statement registration sent to a project database, one per entry, lower-cased. */
  const statements = () =>
    host.psql
      .flatMap((c) => c.sql.split(';'))
      .map((s) => s.replace(/\s+/g, ' ').trim())
      .filter((s) => s && !s.startsWith('select'))
  const API_ROLES = /\b(anon|authenticated|service_role|public)\b\s*(,|$)/

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-rv4-'))
    host = new FakeHost()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe("registration changes only what `postgres` may do, never the API roles' access", () => {
    it('control: a fresh project still ends able to db push', async () => {
      expect((await registerTenantOnPooler(tenant('c-1'), deps())).status).toBe('registered')
      expect(dbPushWorks('c-1', 'supabase_multitenant')).toBe(true)
      expect(statements().length).toBeGreaterThan(0)
    })

    it('grants nothing to anon, authenticated, service_role or PUBLIC (a revoke by the tenant survives)', async () => {
      await registerTenantOnPooler(tenant('r-1'), deps())
      const grantsToApiRoles = statements().filter((s) => /\bgrant\b/.test(s) && API_ROLES.test(s.split(/\bto\b/).pop() ?? ''))
      expect(grantsToApiRoles).toEqual([])
    })

    it('never re-grants existing objects (`on all tables|sequences|functions in schema`)', async () => {
      await registerTenantOnPooler(tenant('r-2'), deps())
      expect(statements().filter((s) => /\bon all (tables|sequences|functions|routines)\b/.test(s))).toEqual([])
    })

    it('never changes default privileges', async () => {
      await registerTenantOnPooler(tenant('r-3'), deps())
      expect(statements().filter((s) => /\balter default privileges\b/.test(s))).toEqual([])
    })

    it('a sync of many tenants, old and new, sends only postgres-scoped CREATE/USAGE grants', async () => {
      host.dbEnv.set('o-1-db', ['POSTGRES_DB=postgres', 'POSTGRES_PASSWORD=x'])
      const r = await syncExternalDb([tenant('o-1'), tenant('n-1'), tenant('n-2', '10123')], deps())
      expect([...r.registered, ...r.unchanged].sort()).toEqual(['n-1', 'n-2', 'o-1'])
      for (const s of statements()) {
        expect(s).toMatch(/^grant (usage, create|create, usage|create|usage) on (database "?[a-z0-9_]+"?|schema public) to postgres$/)
      }
      expect(dbPushWorks('o-1', 'postgres')).toBe(true)
      expect(dbPushWorks('n-2', 'supabase_multitenant')).toBe(true)
    })

    it('an unchanged tenant whose grants are intact is not re-granted on every sync', async () => {
      await registerTenantOnPooler(tenant('u-1'), deps())
      host.psql.length = 0
      const again = await syncExternalDb([tenant('u-1')], deps())
      expect([...again.registered, ...again.unchanged]).toEqual(['u-1'])
      expect(statements()).toEqual([])
    })
  })
})
