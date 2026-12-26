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
 * Reviewer attack cases, round 5, for external database access (#164).
 *
 * Class: "the probe and the grant disagree about what db push needs". Registration asks one
 * question (may `postgres` create in the database AND in `public`?) and grants only when the
 * answer is no. If the probe checks less than the grant gives, a project that holds one of the two
 * privileges but lost the other is reported registered while `supabase db push` is refused (a
 * tenant or a restore that ran `revoke create on schema public from postgres`, or a database
 * whose CREATE was revoked while public kept it). One case per partial state, for a first
 * registration and for an already registered (unchanged) tenant on sync. The fake host is the one
 * from the round-4 cases.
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

describe('external database access: reviewer attack cases, round 5 (#164)', () => {
  let dir: string
  let host: FakeHost
  const deps = (env: Record<string, string> = ON): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })
  const key = (slug: string, database = 'supabase_multitenant') => `${slug}-db/${database}`
  const dbPushWorks = (slug: string, database = 'supabase_multitenant') =>
    host.dbCreate.has(key(slug, database)) && host.publicCreate.has(key(slug, database))

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-rv5-'))
    host = new FakeHost()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe('a project that holds only one of the two privileges db push needs', () => {
    it('database CREATE kept, public CREATE revoked: first registration restores public CREATE', async () => {
      host.dbCreate.add(key('p-1'))
      const r = await registerTenantOnPooler(tenant('p-1'), deps())
      expect(r.status).toBe('registered')
      expect(dbPushWorks('p-1')).toBe(true)
    })

    it('public CREATE kept, database CREATE revoked: first registration restores database CREATE', async () => {
      host.publicCreate.add(key('p-2'))
      const r = await registerTenantOnPooler(tenant('p-2'), deps())
      expect(r.status).toBe('registered')
      expect(dbPushWorks('p-2')).toBe(true)
    })

    it('an old project (data in postgres) with only database CREATE gets public CREATE in that database', async () => {
      host.dbEnv.set('p-3-db', ['POSTGRES_DB=postgres', 'POSTGRES_PASSWORD=x'])
      host.dbCreate.add(key('p-3', 'postgres'))
      const r = await registerTenantOnPooler(tenant('p-3'), deps())
      expect(r.status).toBe('registered')
      expect(dbPushWorks('p-3', 'postgres')).toBe(true)
      expect(host.publicCreate.has(key('p-3'))).toBe(false)
    })

    it.each([
      ['public CREATE', 'publicCreate'],
      ['database CREATE', 'dbCreate'],
    ] as const)('an unchanged tenant that lost %s is repaired by the next sync, without a new PUT', async (_n, lost) => {
      expect((await registerTenantOnPooler(tenant('u-5'), deps())).status).toBe('registered')
      const puts = host.puts
      host[lost].delete(key('u-5'))
      expect(dbPushWorks('u-5')).toBe(false)
      const r = await syncExternalDb([tenant('u-5')], deps())
      expect([...r.registered, ...r.unchanged]).toEqual(['u-5'])
      expect(dbPushWorks('u-5')).toBe(true)
      // The tenant's pools are not cut for a privilege repair.
      expect(host.puts).toBe(puts)
    })

    it('a probe that answers anything but a single "t" is not taken as yes', async () => {
      for (const answer of ['', 'f', 'true', 't\nf', 'T']) {
        host = new FakeHost()
        const slug = `q-${answer.length}-${answer.charCodeAt(0) || 0}`
        const run = host.run
        const probing: PoolerDeps = {
          ...deps(),
          run: async (c, a, o) => (a.includes('-tA') && a.includes('psql') ? { code: 0, stdout: `${answer}\n`, stderr: '' } : run(c, a, o)),
        }
        const r = await registerTenantOnPooler(tenant(slug), probing)
        expect(r.status).toBe('registered')
        expect(dbPushWorks(slug)).toBe(true)
      }
    })
  })
})
