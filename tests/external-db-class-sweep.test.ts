import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  MANAGED_LABEL,
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  POOLER_NETWORK,
  RELAY_IMAGE,
  buildPoolerRunArgs,
  buildRelayCreateArgs,
  ensureSharedPooler,
  registerTenantOnPooler,
  syncExternalDb,
  unregisterTenantFromPooler,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { buildConnectionStrings, connectionStringsForProject, loadExternalDbConfig } from '../src/lib/external-db'
import { databaseFromEnvLines } from '../src/lib/tenant-database'
import { makeTlsPair, reissueCert } from './helpers/pooler-metadata'
import { databaseFromContainerEnv } from '../src/lib/backup'

/**
 * The class sweep for round 1 of #164 (constitution I): what the pooler and the relays expose to a
 * tenant network, which database name every path renders, and what a change of any pooler input
 * or lifecycle event does to the other tenants. One cell per row, so a new variant is a new row.
 */

type Container = { running: boolean; labels: Record<string, string>; args: string[]; networks: Set<string> }

class Host {
  containers = new Map<string, Container>()
  networks = new Set<string>()
  tenants = new Set<string>()
  dbEnv = new Map<string, string[]>()
  calls: string[][] = []
  /** Every `docker run` / `docker create` command line, for argument assertions. */
  creates: string[][] = []

  run: PoolerDeps['run'] = async (command, args, options) => {
    const ok = (stdout = ''): CommandResult => ({ code: 0, stdout, stderr: '' })
    const fail = (stderr: string): CommandResult => ({ code: 1, stdout: '', stderr })
    if (command === 'openssl') {
      await fs.writeFile(args[args.indexOf('-out') + 1], `CERT-${Math.random()}`)
      await fs.writeFile(args[args.indexOf('-keyout') + 1], `KEY-${Math.random()}`)
      return ok()
    }
    this.calls.push(args)
    const [sub, ...rest] = args
    switch (sub) {
      case 'image':
      case 'pull':
      case 'start':
        if (sub === 'start') {
          const c = this.containers.get(rest[0])
          if (c) c.running = true
        }
        return ok()
      case 'network': {
        const [verb, ...names] = rest
        if (verb === 'inspect') return this.networks.has(names[0]) ? ok() : fail('No such network')
        if (verb === 'create') return this.networks.add(names[0]) && ok()
        if (verb === 'rm') return this.networks.delete(names[0]) ? ok() : fail('No such network')
        if (verb === 'connect') {
          const c = this.containers.get(names[1])
          if (!c) return fail('No such container')
          if (c.networks.has(names[0])) return fail('endpoint with name already exists in network')
          c.networks.add(names[0])
          return ok()
        }
        return fail('unknown network verb')
      }
      case 'ps':
        return ok([...this.containers].filter(([, c]) => c.labels[MANAGED_LABEL] === 'relay').map(([n]) => n).join('\n'))
      case 'inspect': {
        const name = rest[rest.length - 1]
        if (rest.includes('--format')) {
          const env = this.dbEnv.get(name)
          return env ? ok(env.join('\n')) : fail('No such object')
        }
        const c = this.containers.get(name)
        if (!c) return fail('No such object')
        if (rest[1].includes('Health')) return ok('healthy')
        return ok(`${c.running}|${c.labels[MANAGED_LABEL] ?? ''}|${c.labels['smbt.config'] ?? ''}`)
      }
      case 'create':
      case 'run': {
        this.creates.push(args)
        const name = args[args.indexOf('--name') + 1]
        if (this.containers.has(name)) return fail('name already in use')
        const labels: Record<string, string> = {}
        args.forEach((a, i) => {
          if (a === '--label') {
            const [k, v] = args[i + 1].split('=')
            labels[k] = v
          }
        })
        const net = args[args.indexOf('--network') + 1]
        this.containers.set(name, { running: sub === 'run', labels, args, networks: new Set([net]) })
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
        const name = rest[rest.length - 1]
        return this.containers.delete(name) ? ok() : fail(`No such container: ${name}`)
      }
      case 'exec': {
        const body = options?.input ?? ''
        const m = /url = "http:\/\/127\.0\.0\.1:4000\/api\/tenants\/([^"]+)"/.exec(body)
        const method = /request = "(\w+)"/.exec(body)?.[1] ?? 'GET'
        const id = m?.[1] ?? ''
        if (method === 'PUT') this.tenants.add(id)
        if (method === 'DELETE') this.tenants.delete(id)
        const status = method === 'PUT' ? 201 : method === 'DELETE' ? 204 : this.tenants.has(id) ? 200 : 404
        return ok(`\n${status}`)
      }
      default:
        return fail(`unhandled docker ${sub}`)
    }
  }
}

const dbEnv = (db?: string) => ['PATH=/usr/bin', ...(db ? [`POSTGRES_DB=${db}`] : [])]
const tenant = (slug: string, password = 'pw-' + slug) => ({ slug, env: { POSTGRES_PASSWORD: password, POSTGRES_PORT: '5432' } })

describe('external database: class sweep (round 1)', () => {
  let dir: string
  let host: Host
  let deps: PoolerDeps
  const make = (over: Record<string, string> = {}): PoolerDeps => ({
    run: host.run,
    sleep: async () => undefined,
    env: { EXTERNAL_DB_HOST: 'db.example.test', ...over },
    dir,
  })

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-sweep-'))
    host = new Host()
    deps = make()
    for (const s of ['a-1', 'b-2', 'c-3']) host.dbEnv.set(`${s}-db`, dbEnv('supabase_multitenant'))
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  /* ---------------------------------------------------------------------------------------- */
  describe('class A: nothing a tenant network can reach except the Postgres relay', () => {
    const config = loadExternalDbConfig({ EXTERNAL_DB_HOST: 'db.example.test' })!
    const pooler = buildPoolerRunArgs(config, { cert: '/c.pem', key: '/k.pem' }, '/pooler.env')
    const relay = buildRelayCreateArgs('a-1', 5432)
    const all = (a: { options: string[]; image: string[] }) => [...a.options, ...a.image]

    it.each([
      ['pooler', pooler],
      ['relay', relay],
    ])('%s: no forwarding between its networks (v4 and v6), no privilege gain', (_n, a) => {
      const args = all(a).join(' ')
      expect(args).toContain('--sysctl net.ipv4.ip_forward=0')
      expect(args).toContain('--sysctl net.ipv6.conf.all.forwarding=0')
      expect(args).toContain('--security-opt no-new-privileges')
      expect(args).not.toMatch(/--privileged|--network host|--pid host|docker\.sock|--cap-add/)
    })

    it('the pooler only ever sits on its own private network, and the relay is the only thing created on both', () => {
      const networks = (a: { options: string[] }) => a.options.filter((_o, i) => a.options[i - 1] === '--network')
      expect(networks(pooler)).toEqual([POOLER_NETWORK])
      expect(networks(relay)).toEqual([POOLER_NETWORK])
    })

    it('the pooler publishes exactly the two configured ports, and the relay publishes nothing', () => {
      const published = pooler.options.filter((_o, i) => pooler.options[i - 1] === '-p')
      expect(published).toEqual(['0.0.0.0:5432:5432', '0.0.0.0:6543:6543'])
      expect(all(relay)).not.toContain('-p')
      expect(all(relay)).not.toContain('--publish-all')
    })

    it('the relay listens on one port and forwards to its own project database only', () => {
      expect(relay.image).toEqual([RELAY_IMAGE, 'TCP-LISTEN:5432,fork,reuseaddr,max-children=100', 'TCP:a-1-db:5432'])
      expect(relay.options).toEqual(expect.arrayContaining(['--cap-drop', 'ALL', '--read-only', '--user', '65534:65534']))
    })

    it.each(['', 'A_1', '../x', 'a b', 'a;b', 'a\nb', 'x'.repeat(61), 'a:5432/../b'])('a relay for slug %j is refused', (slug) => {
      expect(() => buildRelayCreateArgs(slug, 5432)).toThrow()
    })
    it.each([0, 65536, 1.5, NaN, -1])('a relay to port %j is refused', (port) => {
      expect(() => buildRelayCreateArgs('a-1', port)).toThrow(/port/)
    })

    it('the Erlang cookie is a random per-install secret kept in the 0600 env file, not the image default', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const text = await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')
      const cookie = /^RELEASE_COOKIE=([0-9a-f]{64})$/m.exec(text)?.[1]
      expect(cookie).toBeDefined()
      expect((await fs.stat(path.join(dir, 'pooler.env'))).mode & 0o777).toBe(0o600)
      expect(host.creates.find((a) => a.includes(POOLER_CONTAINER))).toContain('--env-file')
    })

    it('an install whose pooler.env predates the cookie gains one, keeps every other key, and replaces the pooler', async () => {
      await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const file = path.join(dir, 'pooler.env')
      const before = (await fs.readFile(file, 'utf8')).split('\n').filter((l) => !l.startsWith('RELEASE_COOKIE='))
      await fs.writeFile(file, before.join('\n'), { mode: 0o600 })
      const r = await ensureSharedPooler(loadExternalDbConfig(deps.env)!, deps)
      const after = await fs.readFile(file, 'utf8')
      expect(after).toMatch(/^RELEASE_COOKIE=[0-9a-f]{64}$/m)
      for (const line of before.filter(Boolean)) expect(after).toContain(line)
      expect(r.recreated).toBe(true)
    })

    it('no pooler container is ever attached to a project network, across the whole lifecycle', async () => {
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      await registerTenantOnPooler(tenant('c-3'), deps)
      await unregisterTenantFromPooler('a-1', deps)
      for (const name of [POOLER_CONTAINER, POOLER_DB_CONTAINER]) {
        expect([...(host.containers.get(name)?.networks ?? [])]).toEqual([POOLER_NETWORK])
      }
      expect(host.calls.filter((a) => a[0] === 'network' && a[1] === 'connect').every((a) => a[3].endsWith('-xr'))).toBe(true)
    })

    it('every container created in the lifecycle carries the forwarding sysctl (table of creations)', async () => {
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      const names = host.creates.map((a) => a[a.indexOf('--name') + 1]).sort()
      expect(names).toEqual([POOLER_CONTAINER, POOLER_DB_CONTAINER, 'a-1-xr', 'b-2-xr'].sort())
      for (const a of host.creates) expect(a.join(' ')).toContain('net.ipv4.ip_forward=0')
    })
  })

  /* ---------------------------------------------------------------------------------------- */
  describe('class B: every rendered database name comes from the project', () => {
    const config = loadExternalDbConfig({ EXTERNAL_DB_HOST: 'db.example.test' })!

    it.each([
      ['a project born since the fix', dbEnv('supabase_multitenant'), 'supabase_multitenant'],
      ['a project born before it (no POSTGRES_DB)', dbEnv(), 'postgres'],
      ['an explicit postgres', dbEnv('postgres'), 'postgres'],
      ['a hostile value in the container env', dbEnv('a/b'), 'postgres'],
      ['an empty value', ['POSTGRES_DB='], 'postgres'],
    ])('%s -> %s', (_n, lines, expected) => {
      expect(databaseFromEnvLines(lines)).toBe(expected)
      // backups read it through the same function
      expect(databaseFromContainerEnv(lines)).toBe(expected)
    })

    it('the pooler registration, session URL, transaction URL and psql line all carry that one name', async () => {
      host.dbEnv.set('a-1-db', dbEnv('supabase_multitenant'))
      host.dbEnv.set('old-9-db', dbEnv())
      host.dbEnv.set('old-9-db', dbEnv())
      for (const [slug, db] of [['a-1', 'supabase_multitenant'], ['old-9', 'postgres']] as const) {
        const c = buildConnectionStrings(config, slug, { database: db })
        expect(c.session.url).toContain(`/${db}?sslmode=`)
        expect(c.transaction.url).toContain(`/${db}?sslmode=`)
        expect(c.psql).toContain(`/${db}?sslmode=`)
        expect(connectionStringsForProject({ EXTERNAL_DB_HOST: 'db.example.test' }, slug, db)!.session.url).toContain(`/${db}?`)
      }
    })

    it('the name has no default: building a URL without one is refused, never guessed', () => {
      // @ts-expect-error the database is required
      expect(() => buildConnectionStrings(config, 'a-1', {})).toThrow(/database/i)
      // @ts-expect-error the database is required
      expect(() => buildConnectionStrings(config, 'a-1')).toThrow()
    })

    it.each([['a/b'], [''], ['a b'], ['x'.repeat(64)], ['a;drop']])('a database named %j is refused in a URL', (db) => {
      expect(() => buildConnectionStrings(config, 'a-1', { database: db })).toThrow(/database/i)
    })

    it('registers each project against the database its container actually uses (new, old, mixed)', async () => {
      host.dbEnv.set('b-2-db', dbEnv()) // an old project
      const seen: Record<string, string> = {}
      const run = host.run
      deps = { ...deps, run: async (c, a, o) => {
        const m = /db_database\\":\\"([^\\]+)\\"/.exec(o?.input ?? '')
        const id = /api\/tenants\/([^"]+)"/.exec(o?.input ?? '')?.[1]
        if (m && id) seen[id] = m[1]
        return run(c, a, o)
      } }
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(seen).toEqual({ 'a-1': 'supabase_multitenant', 'b-2': 'postgres' })
    })

    it('a project whose database container is missing is reported with a reason and skipped, others carry on', async () => {
      host.dbEnv.delete('a-1-db')
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(r.registered).toEqual(['b-2'])
      expect(r.skipped).toEqual([{ slug: 'a-1', detail: expect.stringMatching(/database container of a-1 was not found/) }])
      expect(host.containers.has('a-1-xr')).toBe(false)
    })
  })

  /* ---------------------------------------------------------------------------------------- */
  describe('class C: every pooler input changes the container, and no event strands another tenant', () => {
    const base = async () => {
      const pair = makeTlsPair(dir, 'seed')
      await fs.copyFile(pair.cert, path.join(dir, 'cert.pem'))
      await fs.copyFile(pair.key, path.join(dir, 'key.pem'))
      return { EXTERNAL_DB_TLS_CERT_PATH: path.join(dir, 'cert.pem'), EXTERNAL_DB_TLS_KEY_PATH: path.join(dir, 'key.pem') }
    }
    const ensure = (d: PoolerDeps) => ensureSharedPooler(loadExternalDbConfig(d.env)!, d)
    // A renewal that keeps the key, and a rotation that replaces both, always as a matching pair.
    const renewCert = async () => reissueCert(path.join(dir, 'key.pem'), path.join(dir, 'cert.pem'))
    const rotateKey = async () => {
      const next = makeTlsPair(dir, 'rotated')
      await fs.copyFile(next.key, path.join(dir, 'key.pem'))
      await fs.copyFile(next.cert, path.join(dir, 'cert.pem'))
    }

    it.each([
      ['the certificate is renewed in place (same path)', renewCert, {}],
      ['the key is rotated in place (same path)', rotateKey, {}],
      ['the session port changes', async () => undefined, { EXTERNAL_DB_SESSION_PORT: '15432' }],
      ['the transaction port changes', async () => undefined, { EXTERNAL_DB_TRANSACTION_PORT: '16543' }],
      ['the bind address changes', async () => undefined, { EXTERNAL_DB_BIND: '127.0.0.1' }],
      ['pooler.env changes (secret rotated by hand)', async () => fs.appendFile(path.join(dir, 'pooler.env'), 'EXTRA=1\n'), {}],
    ])('%s -> the pooler is replaced', async (_n, change, over) => {
      const cfg = await base()
      await ensure(make(cfg))
      await change()
      const r = await ensure(make({ ...cfg, ...over }))
      expect(r.recreated).toBe(true)
    })

    it('a changed host with the self-signed certificate re-issues it and replaces the pooler (was: "unchanged" with the old cert)', async () => {
      await ensure(deps)
      const first = host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']
      const r = await ensure(make({ EXTERNAL_DB_HOST: '127.0.0.1' }))
      expect(r.recreated).toBe(true)
      expect(host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']).not.toBe(first)
    })

    it('nothing changed -> the pooler is left alone (an unnecessary restart cuts live connections)', async () => {
      await ensure(deps)
      const r = await ensure(deps)
      expect(r.recreated).toBe(false)
      expect(host.creates.filter((a) => a.includes(POOLER_CONTAINER))).toHaveLength(1)
    })

    it('replacing the pooler keeps every other tenant registered and reachable: relays stay, tenants stay, deploy of A changes nothing for B', async () => {
      const cfg = await base()
      deps = make(cfg)
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(host.tenants).toEqual(new Set(['a-1', 'b-2']))

      reissueCert(path.join(dir, 'key.pem'), path.join(dir, 'cert.pem'))
      const r = await registerTenantOnPooler(tenant('a-1'), deps) // only A is deployed
      expect(r.status).not.toBe('error')
      expect(host.creates.filter((a) => a.includes(POOLER_CONTAINER))).toHaveLength(2) // replaced once
      // B: its relay is untouched and still on B's network, and the pooler still knows it
      expect(host.containers.get('b-2-xr')!.running).toBe(true)
      expect(host.containers.get('b-2-xr')!.networks.has('b-2_default')).toBe(true)
      expect(host.tenants.has('b-2')).toBe(true)
    })

    it('a pooler whose metadata was lost is repaired by the next deploy of ANY project, for every project with a relay', async () => {
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      host.tenants.clear() // the pooler's own database was wiped
      await fs.rm(path.join(dir, 'tenants'), { recursive: true, force: true }) // and the panel's markers with it
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
      expect(r.registered.sort()).toEqual(['a-1', 'b-2'])
      expect(host.tenants).toEqual(new Set(['a-1', 'b-2']))
    })

    describe('turning the feature off', () => {
      it('removes the pooler, its database and every relay, un-publishing the ports; keeps data, certificates and secrets', async () => {
        await syncExternalDb([tenant('a-1'), tenant('b-2')], deps)
        const off = await syncExternalDb([tenant('a-1'), tenant('b-2')], { ...deps, env: {} })
        expect(off.enabled).toBe(false)
        expect(off.removed.sort()).toEqual(['a-1-xr', 'b-2-xr', POOLER_CONTAINER, POOLER_DB_CONTAINER].sort())
        expect([...host.containers.keys()]).toEqual([])
        expect(host.networks.has(POOLER_NETWORK)).toBe(false)
        await expect(fs.stat(path.join(dir, 'pooler.env'))).resolves.toBeDefined()
        await expect(fs.stat(path.join(dir, 'tls', 'cert.pem'))).resolves.toBeDefined()
      })

      it('is idempotent, and switching back on registers everybody again', async () => {
        await syncExternalDb([tenant('a-1')], deps)
        await syncExternalDb([tenant('a-1')], { ...deps, env: {} })
        const again = await syncExternalDb([tenant('a-1')], { ...deps, env: {} })
        expect(again.removed).toEqual([])
        const on = await syncExternalDb([tenant('a-1')], deps)
        expect(on.registered).toEqual(['a-1'])
        expect(host.containers.get('a-1-xr')!.networks.has('a-1_default')).toBe(true)
      })

      it('never touches a container it did not create, even one with a managed-looking name', async () => {
        host.containers.set(POOLER_CONTAINER, { running: true, labels: {}, args: [], networks: new Set() })
        host.containers.set('x-1-xr', { running: true, labels: { [MANAGED_LABEL]: 'pooler' }, args: [], networks: new Set() })
        const r = await syncExternalDb([], { ...deps, env: {} })
        expect(r.removed).toEqual([])
        expect(host.containers.size).toBe(2)
      })

      it('a delete with the feature off still removes the project\'s relay, so compose down can remove the network', async () => {
        await syncExternalDb([tenant('a-1')], deps)
        const r = await unregisterTenantFromPooler('a-1', { ...deps, env: {} })
        expect(r.status).toBe('disabled')
        expect(host.containers.has('a-1-xr')).toBe(false)
        expect(host.containers.has('smbt-shared-pooler')).toBe(false)
      })
    })

    describe('state x event: a project\'s relay and registration', () => {
      const states: Array<[string, () => Promise<void>]> = [
        ['never set up', async () => undefined],
        ['registered', async () => void (await registerTenantOnPooler(tenant('a-1'), deps))],
        ['relay stopped', async () => {
          await registerTenantOnPooler(tenant('a-1'), deps)
          host.containers.get('a-1-xr')!.running = false
        }],
        ['relay removed by hand', async () => {
          await registerTenantOnPooler(tenant('a-1'), deps)
          host.containers.delete('a-1-xr')
        }],
      ]
      it.each(states)('state "%s": deploy ends registered with a running relay on the project network', async (_n, setup) => {
        await setup()
        const r = await registerTenantOnPooler(tenant('a-1'), deps)
        expect(r.status).not.toBe('error')
        const relay = host.containers.get('a-1-xr')!
        expect(relay.running).toBe(true)
        expect(relay.networks.has('a-1_default')).toBe(true)
        expect(host.tenants.has('a-1')).toBe(true)
      })
      it.each(states)('state "%s": delete ends with no relay, no tenant and no error thrown', async (_n, setup) => {
        await setup()
        await expect(unregisterTenantFromPooler('a-1', deps)).resolves.toBeDefined()
        expect(host.containers.has('a-1-xr')).toBe(false)
        expect(host.tenants.has('a-1')).toBe(false)
      })
    })
  })
})
