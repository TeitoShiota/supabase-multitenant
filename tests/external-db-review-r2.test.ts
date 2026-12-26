import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  POOLER_NETWORK,
  RELAY_IMAGE,
  buildRelayCreateArgs,
  registerTenantOnPooler,
  syncExternalDb,
  unregisterTenantFromPooler,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { MetadataModel } from './helpers/pooler-metadata'


/**
 * Reviewer attack cases, round 2, for external database access (#164).
 *
 * The fake docker host below is the implementer's own (tests/external-db-apply.test.ts), copied so
 * these cases run against the same in-memory model of containers, networks and the pooler API.
 */
class FakeHost {
  meta = new MetadataModel()
  containers = new Map<string, { running: boolean; labels: Record<string, string>; args: string[] }>()
  networks = new Set<string>()
  /** Project networks a relay is attached to (the pooler itself must never appear here). */
  joined = new Set<string>()
  relayNet = new Map<string, string>()
  /** `POSTGRES_DB` lines per `<slug>-db`; a slug missing from `dbMissing` gets the new-project default. */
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
        return ok()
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
          // the project's own db container: its environment is the source of the database name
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
    let body = ''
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
    if (this.apiStatusOverride !== null) {
      status = this.apiStatusOverride
      body = '{"error":"boom password=hunter2-secret"}'
    }
    return { code: 0, stdout: `${body}\n${status}`, stderr: '' }
  }

  dockerCalls(...prefix: string[]) {
    return this.calls.filter((c) => c.command === 'docker' && prefix.every((p, i) => c.args[i] === p))
  }
}

const ON = { EXTERNAL_DB_HOST: 'db.example.test' }
const SECRETS_THE_DATABASE_DOES_NOT_USE = ['VAULT_ENC_KEY', 'API_JWT_SECRET', 'METRICS_JWT_SECRET', 'SECRET_KEY_BASE', 'RELEASE_COOKIE']

const tenant = (slug: string, port = '5432') => ({
  slug,
  env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: port },
})

describe('external database access: reviewer attack cases, round 2 (#164)', () => {
  let dir: string
  let host: FakeHost
  const deps = (env: Record<string, string>): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r2-'))
    host = new FakeHost()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe('switching the feature off (docs/external-database.md: "deploying/deleting any project removes the pooler")', () => {
    it('a deploy after EXTERNAL_DB_HOST is unset leaves no pooler publishing ports', async () => {
      expect((await registerTenantOnPooler(tenant('a-1'), deps(ON))).status).toBe('registered')
      expect(host.containers.has(POOLER_CONTAINER)).toBe(true)

      await registerTenantOnPooler(tenant('b-2'), deps({}))

      expect([...host.containers.keys()]).toEqual([])
    })

    it('a delete after EXTERNAL_DB_HOST is unset leaves no pooler publishing ports', async () => {
      expect((await registerTenantOnPooler(tenant('a-1'), deps(ON))).status).toBe('registered')

      await unregisterTenantFromPooler('b-2', deps({}))

      expect(host.containers.has(POOLER_CONTAINER)).toBe(false)
      expect(host.containers.has(POOLER_DB_CONTAINER)).toBe(false)
    })
  })

  describe('lockdown of every container the feature starts', () => {
    it('the pooler metadata database runs with no-new-privileges and forwarding off, like the pooler and relays', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps(ON))
      const args = host.containers.get(POOLER_DB_CONTAINER)!.args.join(' ')
      expect(args).toContain('--security-opt no-new-privileges')
      expect(args).toContain('--sysctl net.ipv4.ip_forward=0')
      expect(args).toContain('--sysctl net.ipv6.conf.all.forwarding=0')
    })

    it('the pooler metadata database is not handed pooler secrets it never uses', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps(ON))
      const args = host.containers.get(POOLER_DB_CONTAINER)!.args
      const keys = new Set<string>()
      for (let i = 0; i < args.length - 1; i++) {
        if (args[i] === '-e' || args[i] === '--env') keys.add(args[i + 1].split('=')[0])
        if (args[i] === '--env-file') {
          for (const line of (await fs.readFile(args[i + 1], 'utf8')).split('\n')) keys.add(line.split('=')[0])
        }
      }
      for (const secret of SECRETS_THE_DATABASE_DOES_NOT_USE) expect(keys.has(secret), secret).toBe(false)
    })

    it('the relay, the only image that sits on tenant networks, is pinned by digest', () => {
      expect(RELAY_IMAGE).toMatch(/@sha256:[0-9a-f]{64}$/)
      expect(buildRelayCreateArgs('a-1', 5432).image[0]).toBe(RELAY_IMAGE)
    })
  })

  describe('tenant networks hold only the relay, across the whole lifecycle', () => {
    it('register, second tenant, pooler replaced, unregister, re-register: no pooler on a tenant network', async () => {
      expect((await registerTenantOnPooler(tenant('a-1'), deps(ON))).status).toBe('registered')
      expect((await registerTenantOnPooler(tenant('b-2'), deps(ON))).status).toBe('registered')
      // Port change replaces the pooler; the tenants must come back through relays only.
      const moved = { ...ON, EXTERNAL_DB_SESSION_PORT: '15432' }
      const synced = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps(moved))
      expect(synced.recreated).toBe(true)
      expect((await unregisterTenantFromPooler('b-2', deps(moved))).status).toBe('registered')
      expect((await registerTenantOnPooler(tenant('b-2'), deps(moved))).status).toBe('registered')

      const connects = host.dockerCalls('network', 'connect')
      expect(connects.length).toBeGreaterThan(0)
      for (const c of connects) {
        const [, , net, container] = c.args
        const owner = /^([a-z0-9-]+)_default$/.exec(net)?.[1]
        expect(owner, net).toBeDefined()
        expect(container).toBe(`${owner}-xr`)
      }
      for (const name of [POOLER_CONTAINER, POOLER_DB_CONTAINER]) {
        const runs = host.calls.filter((c) => c.command === 'docker' && c.args[0] === 'run' && c.args.includes(name))
        expect(runs.length).toBeGreaterThan(0)
        for (const r of runs) {
          expect(r.args[r.args.indexOf('--network') + 1]).toBe(POOLER_NETWORK)
          expect(r.args.join(' ')).not.toMatch(/_default\b/)
        }
      }
      // Only the two TLS listeners are published, and only on the configured bind address.
      const pooler = host.containers.get(POOLER_CONTAINER)!.args
      const published = pooler.flatMap((a, i) => (a === '-p' ? [pooler[i + 1]] : []))
      expect(published).toEqual(['0.0.0.0:15432:5432', '0.0.0.0:6543:6543'])
    })
  })

  describe('hostile stored database ports never reach docker', () => {
    const hostile = ['0', '65536', '99999', '-1', '5432\n', '5432 ', ' 5432', '0x1538', '1e3', '+5432', '5432;id', '', '５４３２', '5432:5433']
    it.each(hostile)('POSTGRES_PORT %j: that tenant is skipped, no relay is built for it, the others carry on', async (port) => {
      const result = await syncExternalDb([tenant('good-1'), tenant('bad-2', port), tenant('good-3')], deps(ON))
      expect(result.registered).toEqual(['good-1', 'good-3'])
      expect(result.skipped.map((s) => s.slug)).toEqual(['bad-2'])
      expect(host.containers.has('bad-2-xr')).toBe(false)
      const touched = host.calls.filter((c) => c.command === 'docker' && c.args.some((a) => a.includes('bad-2-db:')))
      expect(touched).toEqual([])
    })
  })

  describe('reserved names held by containers this panel did not create', () => {
    it('a foreign <slug>-xr is never removed or reused: not on register, not on delete, not on switch-off', async () => {
      host.containers.set('a-1-xr', { running: true, labels: {}, args: [] })

      expect((await registerTenantOnPooler(tenant('a-1'), deps(ON))).status).toBe('error')
      const unreg = await unregisterTenantFromPooler('a-1', deps(ON))
      expect(unreg.status).toBe('error')
      await syncExternalDb([], deps({}))

      expect(host.containers.get('a-1-xr')?.labels).toEqual({})
      const removals = host.calls.filter((c) => c.command === 'docker' && c.args[0] === 'rm' && c.args.includes('a-1-xr'))
      expect(removals).toEqual([])
    })

    it('a foreign smbt-shared-pooler is neither replaced nor removed', async () => {
      host.containers.set(POOLER_CONTAINER, { running: true, labels: {}, args: ['theirs'] })

      expect((await registerTenantOnPooler(tenant('a-1'), deps(ON))).status).toBe('error')
      await syncExternalDb([], deps({}))

      expect(host.containers.get(POOLER_CONTAINER)?.args).toEqual(['theirs'])
    })
  })

})
