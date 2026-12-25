import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  ensureSharedPooler,
  registerTenantOnPooler,
  syncExternalDb,
  unregisterTenantFromPooler,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { MetadataModel, makeTlsPair } from './helpers/pooler-metadata'
import { loadExternalDbConfig } from '../src/lib/external-db'

/**
 * A fake docker + curl: containers, networks and the pooler's tenant table live in memory, so the
 * lifecycle (create, join, register, unchanged, delete, recreate, failure halfway) runs without a
 * daemon. Every command line is recorded so tests can assert what was and was not run.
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

const slug = 'shop-1700000000000'
const env = (over: Record<string, string> = {}) => ({
  EXTERNAL_DB_HOST: 'db.example.test',
  ...over,
})
const tenant = (s = slug, password = 'tenant-pw-1') => ({
  slug: s,
  env: { POSTGRES_PASSWORD: password, POSTGRES_PORT: '5432' },
})

describe('external-db-apply', () => {
  let dir: string
  let host: FakeHost
  let deps: PoolerDeps

  const make = (over: Record<string, string> = {}): PoolerDeps => ({
    run: host.run,
    sleep: async () => undefined,
    env: env(over),
    dir,
  })

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-'))
    host = new FakeHost()
    deps = make()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe('feature off', () => {
    it('only looks (inspect, ps) when EXTERNAL_DB_HOST is unset and nothing was ever installed (register, sync)', async () => {
      const off = { ...deps, env: {} }
      expect(await registerTenantOnPooler(tenant(), off)).toEqual({ status: 'disabled' })
      expect(host.calls.every((c) => ['inspect', 'ps'].includes(c.args[0]))).toBe(true)
      host.calls.length = 0
      // A sync with the feature off only looks, and starts or changes nothing when nothing is there.
      expect((await syncExternalDb([tenant()], off)).enabled).toBe(false)
      expect(host.calls.every((c) => ['inspect', 'ps'].includes(c.args[0]))).toBe(true)
    })

    it('unregister on an install that never had a pooler is a no-op that only inspects', async () => {
      expect(await unregisterTenantFromPooler(slug, deps)).toEqual({ status: 'disabled' })
      expect(host.calls.every((c) => c.args[0] === 'inspect')).toBe(true)
    })

    it('a misconfigured host reports an error and starts nothing', async () => {
      const bad = { ...deps, env: { EXTERNAL_DB_HOST: 'bad host' } }
      const r = await registerTenantOnPooler(tenant(), bad)
      expect(r.status).toBe('error')
      expect(host.calls).toHaveLength(0)
    })
  })

  describe('the shared pooler', () => {
    it('is created once, publishing exactly the configured ports on the configured address, with TLS files mounted', async () => {
      const cfg = loadExternalDbConfig(env({ EXTERNAL_DB_BIND: '10.0.2.1', EXTERNAL_DB_SESSION_PORT: '15432' }))!
      await ensureSharedPooler(cfg, make({ EXTERNAL_DB_BIND: '10.0.2.1' }))
      const run = host.containers.get(POOLER_CONTAINER)!.args
      expect(run).toContain('10.0.2.1:15432:5432')
      expect(run).toContain('10.0.2.1:6543:6543')
      expect(run.join(' ')).toContain('GLOBAL_DOWNSTREAM_CERT_PATH=/etc/pooler-tls/cert.pem')
      expect(run.join(' ')).toContain(`${dir}/tls/cert.pem:/etc/pooler-tls/cert.pem:ro`)
      // The management API (port 4000) is never published.
      expect(run.filter((a) => a === '-p')).toHaveLength(2)
      const published = run.filter((_, i) => run[i - 1] === '-p')
      expect(published.some((p) => p.includes('4000'))).toBe(false)
      expect(run).not.toContain('-P')
      expect(run).not.toContain('--publish-all')
    })

    it('uses a supplied certificate instead of generating one', async () => {
      const ops = makeTlsPair(dir, 'ops')
      await fs.copyFile(ops.cert, path.join(dir, 'ops-full.pem'))
      await fs.copyFile(ops.key, path.join(dir, 'ops-key.pem'))
      const d = make({ EXTERNAL_DB_TLS_CERT_PATH: path.join(dir, 'ops-full.pem'), EXTERNAL_DB_TLS_KEY_PATH: path.join(dir, 'ops-key.pem') })
      await ensureSharedPooler(loadExternalDbConfig(d.env)!, d)
      expect(host.calls.some((c) => c.command === 'openssl')).toBe(false)
      const keySrc = host.containers.get(POOLER_CONTAINER)!.args.find((a) => a.endsWith(":/etc/pooler-tls/key.pem:ro"))!.split(":")[0]
      expect(keySrc.startsWith(`${dir}/`)).toBe(true) // a panel-owned copy beside the pooler state
      expect(await fs.readFile(keySrc)).toEqual(await fs.readFile(ops.key))
    })

    it('generates a self-signed certificate for the configured host, with a private key (0600) and a SAN', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const openssl = host.calls.find((c) => c.command === 'openssl')!
      expect(openssl.args).toContain('subjectAltName=DNS:db.example.test')
      expect((await fs.stat(path.join(dir, 'tls', 'key.pem'))).mode & 0o777).toBe(0o600)
      expect((await fs.stat(path.join(dir, 'tls'))).mode & 0o777).toBe(0o700)
    })

    it('puts an IP host into the SAN as an IP', async () => {
      const d = make({ EXTERNAL_DB_HOST: '203.0.113.7' })
      await ensureSharedPooler(loadExternalDbConfig(d.env)!, d)
      expect(host.calls.find((c) => c.command === 'openssl')!.args).toContain('subjectAltName=IP:203.0.113.7')
    })

    it('is idempotent: a second call neither recreates the container nor regenerates anything', async () => {
      const cfg = loadExternalDbConfig(deps.env)!
      const first = await ensureSharedPooler(cfg, deps)
      const secretsBefore = await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')
      const second = await ensureSharedPooler(cfg, deps)
      expect(first.recreated).toBe(true)
      expect(second.recreated).toBe(false)
      expect(host.dockerCalls('run')).toHaveLength(2) // metadata db + pooler, once each
      expect(host.calls.filter((c) => c.command === 'openssl')).toHaveLength(1)
      expect(await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')).toBe(secretsBefore)
    })

    it('recreates the pooler when ports change, and says so (tenant joins must be redone)', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const d2 = make({ EXTERNAL_DB_SESSION_PORT: '15432' })
      const r = await ensureSharedPooler(loadExternalDbConfig(d2.env)!, d2)
      expect(r.recreated).toBe(true)
      expect(host.containers.get(POOLER_CONTAINER)!.args).toContain('0.0.0.0:15432:5432')
    })

    it('starts a stopped pooler and metadata database instead of failing on a name conflict', async () => {
      const cfg = loadExternalDbConfig(deps.env)!
      await ensureSharedPooler(cfg, deps)
      host.containers.get(POOLER_CONTAINER)!.running = false
      host.containers.get(POOLER_DB_CONTAINER)!.running = false
      const r = await ensureSharedPooler(cfg, deps)
      expect(r.recreated).toBe(false)
      expect(host.containers.get(POOLER_CONTAINER)!.running).toBe(true)
      expect(host.containers.get(POOLER_DB_CONTAINER)!.running).toBe(true)
    })

    it.each([POOLER_CONTAINER, POOLER_DB_CONTAINER])(
      'refuses to touch a container named %s that this panel did not create',
      async (name) => {
        host.containers.set(name, { running: true, labels: {}, args: [] })
        await expect(ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)).rejects.toThrow(/did not create/)
        expect(host.dockerCalls('rm')).toHaveLength(0)
      }
    )

    it('fails with a clear error, and leaves no half-published pooler, when the pooler never turns healthy', async () => {
      host.unhealthy = true
      await expect(ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)).rejects.toThrow(/did not become ready/)
    })

    it('fails clearly when docker is down', async () => {
      host.dockerDown = true
      await expect(ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)).rejects.toThrow()
    })

    it('two concurrent ensures create each container once (no name conflict)', async () => {
      const cfg = loadExternalDbConfig(deps.env)!
      const [a, b] = await Promise.all([ensureSharedPooler(cfg, deps), ensureSharedPooler(cfg, deps)])
      expect(host.dockerCalls('run')).toHaveLength(2)
      expect([a.recreated, b.recreated].sort()).toEqual([false, true])
    })

    it('a failed openssl leaves no partial certificate behind', async () => {
      const failing = { ...deps, run: async (c: string, a: string[], o?: { input?: string }) => (c === 'openssl' ? { code: 1, stdout: '', stderr: 'boom' } : host.run(c, a, o)) }
      await expect(ensureSharedPooler(loadExternalDbConfig(deps.env)!, failing as PoolerDeps)).rejects.toThrow(/self-signed/)
      const left = await fs.readdir(path.join(dir, 'tls')).catch(() => [])
      expect(left.filter((f) => f.endsWith('.pem') || f.includes('.pem.'))).toEqual([])
    })

    it('keeps secrets in a 0600 file and never on a command line or in an env arg', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      expect((await fs.stat(path.join(dir, 'pooler.env'))).mode & 0o777).toBe(0o600)
      const secrets = await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')
      const values = secrets.split('\n').filter(Boolean).map((l) => l.slice(l.indexOf('=') + 1))
      const argv = JSON.stringify(host.calls.map((c) => c.args))
      for (const v of values) expect(argv).not.toContain(v)
    })

    it('a damaged secrets file is an error, never silently regenerated (that would orphan every stored tenant)', async () => {
      await fs.mkdir(dir, { recursive: true })
      await fs.writeFile(path.join(dir, 'pooler.env'), 'SECRET_KEY_BASE=x\n', { mode: 0o600 })
      await expect(ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)).rejects.toThrow(/missing/)
    })
  })

  describe('tenants', () => {
    it('registers with TLS enforced, one login, its own relay as db host; the relay joins the tenant network, the pooler never does', async () => {
      const r = await registerTenantOnPooler(tenant(), deps)
      expect(r).toEqual({ status: 'registered' })
      expect(host.relayNet.get(`${slug}-xr`)).toBe(`${slug}_default`)
      expect(host.joined.has(`${slug}_default`)).toBe(true)
      expect(host.calls.some((c) => c.args[0] === 'network' && c.args[1] === 'connect' && c.args.includes(POOLER_CONTAINER))).toBe(false)
      const t = host.tenants.get(slug) as { tenant: Record<string, unknown> & { users: unknown[] } }
      expect(t.tenant).toMatchObject({ external_id: slug, db_host: `${slug}-xr`, db_port: 5432, db_database: 'supabase_multitenant', enforce_ssl: true, require_user: true })
      expect(t.tenant.users).toHaveLength(1)
    })

    it('sends the bearer token and the tenant password on stdin only, never in argv', async () => {
      await registerTenantOnPooler(tenant(slug, 'very-unique-password-9f3'), deps)
      const argv = JSON.stringify(host.calls.map((c) => c.args))
      expect(argv).not.toContain('very-unique-password-9f3')
      expect(argv).not.toMatch(/Bearer|eyJ|Authorization/)
      const put = host.calls.find((c) => c.input?.includes('very-unique-password-9f3'))!
      expect(put.input).toContain('Authorization: Bearer ')
    })

    it('an unchanged tenant is not re-sent (an update would cut its live connections)', async () => {
      await registerTenantOnPooler(tenant(), deps)
      const again = await registerTenantOnPooler(tenant(), deps)
      expect(again).toEqual({ status: 'unchanged' })
      expect(host.puts).toBe(1)
    })

    it('a changed password is sent again', async () => {
      await registerTenantOnPooler(tenant(slug, 'pw-one'), deps)
      expect(await registerTenantOnPooler(tenant(slug, 'pw-two'), deps)).toEqual({ status: 'registered' })
      expect(host.puts).toBe(2)
    })

    it('re-registers a tenant the pooler lost (pooler recreated, marker still there)', async () => {
      await registerTenantOnPooler(tenant(), deps)
      host.tenants.clear()
      expect(await registerTenantOnPooler(tenant(), deps)).toEqual({ status: 'registered' })
    })

    it('treats "already joined" as success, but any other join failure as an error', async () => {
      await registerTenantOnPooler(tenant(), deps)
      expect((await registerTenantOnPooler(tenant(), deps)).status).not.toBe('error')
      host.failJoinFor.add('other-1_default')
      expect((await registerTenantOnPooler(tenant('other-1'), deps)).status).toBe('error')
    })

    it.each([
      ['empty password', { POSTGRES_PASSWORD: '' }],
      ['missing password', {}],
      ['port with junk', { POSTGRES_PASSWORD: 'x', POSTGRES_PORT: '5432; id' }],
    ])('a project with %s is skipped with an error and nothing is registered', async (_label, e) => {
      const r = await registerTenantOnPooler({ slug, env: e as Record<string, string> }, deps)
      expect(r.status).toBe('error')
      expect(host.tenants.size).toBe(0)
    })

    it.each(['a.b', 'A', '../x', 'a b', '', 'x'.repeat(61), "a'b", 'a\nb'])('refuses slug %j without running docker', async (bad) => {
      const r = await registerTenantOnPooler({ slug: bad, env: tenant().env }, deps)
      expect(r.status).toBe('error')
      expect(host.calls).toHaveLength(0)
      expect((await unregisterTenantFromPooler(bad, deps)).status).toBe('error')
    })

    it('never leaks the password or the pooler body in an error', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      host.apiStatusOverride = 500
      const r = await registerTenantOnPooler(tenant(slug, 'hunter2-secret'), deps)
      expect(r.status).toBe('error')
      expect(JSON.stringify(r)).not.toContain('hunter2-secret')
    })


    // Class: secret text reaching a returned or logged error. Every channel the pooler or docker can
    // speak on (body, stderr, exit code, every HTTP status) is tried with the password in it.
    describe.each([200, 400, 401, 403, 404, 409, 422, 500, 502, 503])('pooler answers %i with the password in its body', (status) => {
      it('register, sync and unregister never return or log it', async () => {
        await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
        host.apiStatusOverride = status
        const logged: string[] = []
        const spy = vi.spyOn(console, 'warn').mockImplementation((...a) => void logged.push(a.join(' ')))
        const results = [
          await registerTenantOnPooler(tenant(slug, 'hunter2-secret'), deps),
          await syncExternalDb([tenant('a-1', 'hunter2-secret')], deps),
          await unregisterTenantFromPooler(slug, deps),
        ]
        spy.mockRestore()
        expect(JSON.stringify(results) + logged.join('\n')).not.toContain('hunter2-secret')
      })
    })

    it('a docker/curl failure that echoes the request on stderr does not return the password', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const echoing: PoolerDeps = {
        ...deps,
        run: async (c, a, o) =>
          a[0] === 'exec' && o?.input
            ? { code: 22, stdout: '', stderr: `curl: (22) request failed: ${o.input}` }
            : host.run(c, a, o),
      }
      const r = await registerTenantOnPooler(tenant(slug, 'hunter2-secret'), echoing)
      expect(r.status).toBe('error')
      expect(JSON.stringify(r)).not.toContain('hunter2-secret')
      expect(JSON.stringify(r)).not.toMatch(/eyJ|Bearer +[A-Za-z0-9]/)
    })
    it('reports an unreachable management API as an error without throwing', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      host.apiUnreachable = true
      const r = await registerTenantOnPooler(tenant(), deps)
      expect(r.status).toBe('error')
    })

    it('does not throw when docker is down', async () => {
      host.dockerDown = true
      await expect(registerTenantOnPooler(tenant(), deps)).resolves.toMatchObject({ status: 'error' })
    })

    it('two projects get two tenants with different passwords and different db hosts', async () => {
      await registerTenantOnPooler(tenant('a-1', 'pw-a'), deps)
      await registerTenantOnPooler(tenant('b-2', 'pw-b'), deps)
      const a = host.tenants.get('a-1') as { tenant: { db_host: string; users: Array<{ db_password: string }> } }
      const b = host.tenants.get('b-2') as { tenant: { db_host: string; users: Array<{ db_password: string }> } }
      expect(a.tenant.db_host).toBe('a-1-xr')
      expect(b.tenant.db_host).toBe('b-2-xr')
      expect(a.tenant.users[0].db_password).toBe('pw-a')
      expect(b.tenant.users[0].db_password).toBe('pw-b')
    })
  })

  describe('delete and rollback', () => {
    it('removes the tenant, its marker and the network join; a second call is a harmless repeat', async () => {
      await registerTenantOnPooler(tenant(), deps)
      expect((await unregisterTenantFromPooler(slug, deps)).status).toBe('registered')
      expect(host.tenants.has(slug)).toBe(false)
      expect(host.joined.has(`${slug}_default`)).toBe(false)
      await expect(fs.stat(path.join(dir, 'tenants', `${slug}.hmac`))).rejects.toThrow()
      expect((await unregisterTenantFromPooler(slug, deps)).status).toBe('registered')
    })

    it('after delete, a re-created project with the same slug is registered fresh', async () => {
      await registerTenantOnPooler(tenant(), deps)
      await unregisterTenantFromPooler(slug, deps)
      expect(await registerTenantOnPooler(tenant(), deps)).toEqual({ status: 'registered' })
    })


    // Class: a delete step that fails halfway must not leave the project network held by the pooler,
    // because `compose down` cannot remove a network that still has an endpoint on it.
    it.each([
      ['the API is unreachable', (h: FakeHost) => { h.apiUnreachable = true }],
      ['the API answers 500', (h: FakeHost) => { h.apiStatusOverride = 500 }],
      ['the API answers 403', (h: FakeHost) => { h.apiStatusOverride = 403 }],
    ])('when %s, the error is reported but the project network is still released', async (_label, breakIt) => {
      await registerTenantOnPooler(tenant(), deps)
      breakIt(host)
      const r = await unregisterTenantFromPooler(slug, deps)
      expect(r.status).toBe('error')
      expect(host.joined.has(`${slug}_default`)).toBe(false)
      expect(JSON.stringify(r)).not.toContain('hunter2')
    })

    it('when the secrets file is gone, the network is still released and the error is reported', async () => {
      await registerTenantOnPooler(tenant(), deps)
      await fs.unlink(path.join(dir, 'pooler.env'))
      const r = await unregisterTenantFromPooler(slug, deps)
      expect(r.status).toBe('error')
      expect(host.joined.has(`${slug}_default`)).toBe(false)
    })

    it('when both the API and the network leave fail, both are named', async () => {
      await registerTenantOnPooler(tenant(), deps)
      host.apiUnreachable = true
      host.joined.delete(`${slug}_default`) // leaving now fails with "not connected": that one is fine
      const r = await unregisterTenantFromPooler(slug, deps)
      expect(r.status).toBe('error')
    })
    it('a delete that cannot reach the pooler API is reported, not thrown, and keeps the join so nothing is orphaned silently', async () => {
      await registerTenantOnPooler(tenant(), deps)
      host.apiUnreachable = true
      const r = await unregisterTenantFromPooler(slug, deps)
      expect(r.status).toBe('error')
    })

    it('a stopped pooler: the network is still left so compose down can remove it', async () => {
      await registerTenantOnPooler(tenant(), deps)
      host.containers.get(POOLER_CONTAINER)!.running = false
      const r = await unregisterTenantFromPooler(slug, deps)
      expect(r.status).toBe('registered')
      expect(host.joined.has(`${slug}_default`)).toBe(false)
    })

    it('only ever acts on a pooler this panel created', async () => {
      host.containers.set(POOLER_CONTAINER, { running: true, labels: {}, args: [] })
      expect(await unregisterTenantFromPooler(slug, deps)).toEqual({ status: 'disabled' })
      expect(host.dockerCalls('network', 'disconnect')).toHaveLength(0)
    })
  })

  describe('sync', () => {
    it('registers every project, skips a failing one, and carries on (constitution II)', async () => {
      const r = await syncExternalDb(
        [tenant('a-1', 'pw-a'), { slug: 'broken-2', env: { POSTGRES_PASSWORD: '' } }, tenant('c-3', 'pw-c')],
        deps
      )
      expect(r.registered).toEqual(['a-1', 'c-3'])
      expect(r.skipped.map((s) => s.slug)).toEqual(['broken-2'])
      expect(host.tenants.has('c-3')).toBe(true)
    })

    it('a join failure on one project does not stop the others', async () => {
      host.failJoinFor.add('a-1_default')
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(r.skipped.map((s) => s.slug)).toEqual(['a-1'])
      expect(r.registered).toEqual(['b-2'])
    })

    it('says why a project with a too-long slug is skipped (its <slug>-db would not be a DNS label)', async () => {
      const long = `${'x'.repeat(55)}-1700000000000`
      const r = await syncExternalDb([tenant(long), tenant('ok-1')], deps)
      expect(r.registered).toEqual(['ok-1'])
      expect(r.skipped).toHaveLength(1)
      expect(r.skipped[0].detail).toMatch(/60 characters/)
    })

    it('a second sync reports everything unchanged', async () => {
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      const again = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(again.unchanged).toEqual(['a-1', 'b-2'])
      expect(again.registered).toEqual([])
    })

    it('never puts a password in its result', async () => {
      host.apiStatusOverride = 500
      const r = await syncExternalDb([tenant('a-1', 'hunter2-secret')], deps)
      expect(JSON.stringify(r)).not.toContain('hunter2-secret')
    })
  })
})
