import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  POOLER_DB_IMAGE,
  POOLER_IMAGE,
  RELAY_IMAGE,
  buildPoolerDbRunArgs,
  registerTenantOnPooler,
  syncExternalDb,
  unregisterTenantFromPooler,
  type CommandResult,
  type PoolerDeps,
  type TenantGuard,
} from '../src/lib/external-db-apply'
import { MetadataModel } from './helpers/pooler-metadata'
import { projectLifecycleGuard } from '../src/lib/external-db-guard'
import { runExclusiveChange, runUnlessDeleting } from '../src/lib/service-groups'
import { makeProjectDir } from './helpers/project-dir'

/**
 * Round 2 review of card H (#164): `supabase db push` through the endpoint, a delete that owns the
 * project, switching the feature off, and the pinned images. Same in-memory docker as the other
 * external-db tests, plus psql: the project's `postgres` role may create schemas only after a grant.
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
  /** psql calls into `<slug>-db`, and the containers where `postgres` may create schemas. */
  psql: Array<{ container: string; args: string[]; input: string }> = []
  canCreate = new Set<string>()
  psqlFails = false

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
        if (rest.includes('psql')) {
          const target = rest[rest.indexOf('-i') + 1]
          this.psql.push({ container: target, args: rest, input: options?.input ?? '' })
          if (this.psqlFails) return fail('psql: FATAL: the database system is starting up')
          const input = options?.input ?? ''
          if (input.startsWith('select pg_catalog.has_database_privilege')) return ok(this.canCreate.has(target) ? 't\n' : 'f\n')
          if (/^grant create on database "[A-Za-z0-9_]+" to postgres;/.test(input)) {
            this.canCreate.add(target)
            return ok('GRANT')
          }
          return fail('unexpected psql input')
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
    let body = ''
    if (method === 'PUT') {
      this.puts++
      if (this.apiStatusOverride !== null) {
        return { code: 0, stdout: `{"error":"boom"}\n${this.apiStatusOverride}`, stderr: '' }
      }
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
const tenant = (slug: string, port = '5432') => ({
  slug,
  env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: port },
})

describe('external database access: round 2 review fixes (#164)', () => {
  let dir: string
  let host: FakeHost
  const deps = (env: Record<string, string> = ON): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r3-'))
    host = new FakeHost()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe('A. `supabase db push` needs CREATE on the project database', () => {
    it('grants postgres CREATE on the real database before the tenant is reported registered', async () => {
      host.dbEnv.set('a-1-db', ['POSTGRES_DB=supabase_multitenant'])
      expect((await registerTenantOnPooler(tenant('a-1'), deps())).status).toBe('registered')
      expect(host.canCreate.has('a-1-db')).toBe(true)
      const fix = host.psql.find((c) => c.input.startsWith('grant create'))!
      expect(fix.input.startsWith('grant create on database "supabase_multitenant" to postgres;\n')).toBe(true)
      // ... and CREATE on `public`, which every ordinary migration needs.
      expect(fix.input).toContain('grant create, usage on schema public to postgres')
      expect(fix.args).toContain('supabase_multitenant')
      // The statement travels on stdin, never in argv (where `ps` would show it).
      expect(fix.args.join(' ')).not.toContain('grant')
    })

    it("uses the project's own database port and an old project's `postgres` database", async () => {
      host.dbEnv.set('a-1-db', ['POSTGRES_DB=postgres'])
      await registerTenantOnPooler(tenant('a-1', '10123'), deps())
      const call = host.psql[0]
      expect(call.args[call.args.indexOf('-p') + 1]).toBe('10123')
      expect(call.args[call.args.indexOf('-d') + 1]).toBe('postgres')
    })

    it('is idempotent: a second deploy only asks, it does not grant again', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      const grants = () => host.psql.filter((c) => c.input.startsWith('grant')).length
      expect(grants()).toBe(1)
      await registerTenantOnPooler(tenant('a-1'), deps())
      expect(grants()).toBe(1)
    })

    it('a failing grant is reported for that tenant, the others carry on (constitution II)', async () => {
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], {
        ...deps(),
        run: async (c, a, o) => {
          if (a.includes('psql') && a.includes('a-1-db')) return { code: 1, stdout: '', stderr: 'boom pw-of-a-1' }
          return host.run(c, a, o)
        },
      })
      expect(r.registered).toEqual(['b-2'])
      expect(r.skipped).toHaveLength(1)
      expect(r.skipped[0].slug).toBe('a-1')
    })

    it('every project in a sync gets the grant (old and new, mixed)', async () => {
      host.dbEnv.set('old-1-db', ['POSTGRES_DB=postgres'])
      await syncExternalDb([tenant('old-1'), tenant('new-2')], deps())
      expect([...host.canCreate].sort()).toEqual(['new-2-db', 'old-1-db'])
    })

    it('a hostile database name never reaches psql', async () => {
      // databaseFromEnvLines falls back to `postgres` for anything else; the grant also refuses.
      host.dbEnv.set('a-1-db', ['POSTGRES_DB=x"; select 1; --'])
      await registerTenantOnPooler(tenant('a-1'), deps())
      for (const c of host.psql) expect(c.input).not.toMatch(/select 1|--/)
    })
  })

  describe('B. a delete owns the project: no registration, no relay, while it runs', () => {
    const guard = (): TenantGuard => projectLifecycleGuard(() => path.join(dir, 'projects'))
    const projectDirOf = (slug: string) => path.join(dir, 'projects', slug, 'docker')

    it('a registration that starts while the delete holds the project is refused and creates nothing', async () => {
      makeProjectDir(dir, 'a-1')
      const projectDir = projectDirOf('a-1')
      let release!: () => void
      const hold = new Promise<void>((r) => (release = r))
      const deleting = runExclusiveChange(projectDir, async () => {
        await unregisterTenantFromPooler('a-1', deps())
        await hold
      }, { hold: true })
      const sync = await syncExternalDb([tenant('a-1')], deps(), guard())
      expect(sync.registered).toEqual([])
      expect(sync.skipped[0].slug).toBe('a-1')
      expect(host.containers.has('a-1-xr')).toBe(false)
      expect(host.joined.has('a-1_default')).toBe(false)
      release()
      await deleting
    })

    it('a registration that queued before the delete started is refused when it gets its turn', async () => {
      makeProjectDir(dir, 'b-2')
      const projectDir = projectDirOf('b-2')
      let release!: () => void
      const gate = new Promise<void>((r) => (release = r))
      // An earlier change holds the project lock; the registration queues behind it.
      let entered!: () => void
      const inside = new Promise<void>((r) => (entered = r))
      const earlier = runUnlessDeleting(projectDir, () => {
        entered()
        return gate
      })
      await inside
      const queued = syncExternalDb([tenant('b-2')], deps(), guard())
      const deleting = runExclusiveChange(
        projectDir,
        async () => {
          await unregisterTenantFromPooler('b-2', deps())
          await fs.rm(path.join(dir, 'projects', 'b-2'), { recursive: true, force: true })
        },
        { hold: true }
      )
      release()
      await earlier
      const result = await queued
      await deleting
      expect(result.registered).toEqual([])
      expect(host.containers.has('b-2-xr')).toBe(false)
    })

    it('a project whose folder is already gone (a list taken before the delete finished) is skipped', async () => {
      const r = await syncExternalDb([tenant('gone-1')], deps(), guard())
      expect(r.registered).toEqual([])
      expect(r.skipped[0].slug).toBe('gone-1')
      expect(host.containers.has('gone-1-xr')).toBe(false)
    })

    it('a slug that tries to leave the projects folder is refused before any docker call', async () => {
      for (const slug of ['../x', 'a/b', '', 'A-1', 'a b']) {
        const r = await syncExternalDb([tenant(slug)], deps(), guard())
        expect(r.registered, slug).toEqual([])
      }
      expect(host.containers.has('../x-xr')).toBe(false)
    })

    it('two projects, one being deleted: only the other registers', async () => {
      makeProjectDir(dir, 'a-1', 'b-2')
      let release!: () => void
      const hold = new Promise<void>((r) => (release = r))
      const deleting = runExclusiveChange(projectDirOf('a-1'), async () => hold, { hold: true })
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps(), guard())
      expect(r.registered).toEqual(['b-2'])
      expect(r.skipped.map((x) => x.slug)).toEqual(['a-1'])
      release()
      await deleting
    })

    it('a project that is not being deleted registers normally through the guard', async () => {
      makeProjectDir(dir, 'c-3')
      const r = await syncExternalDb([tenant('c-3')], deps(), guard())
      expect(r.registered).toEqual(['c-3'])
      expect(host.containers.has('c-3-xr')).toBe(true)
    })

    it('a guard that throws skips that tenant and carries on with the next', async () => {
      const guard: TenantGuard = (slug, fn) => (slug === 'a-1' ? Promise.reject(new Error('being deleted')) : fn())
      const r = await syncExternalDb([tenant('a-1'), tenant('b-2')], deps(), guard)
      expect(r.registered).toEqual(['b-2'])
      expect(r.skipped).toEqual([{ slug: 'a-1', detail: 'being deleted' }])
    })

    it('after the delete the network can be released: no relay, no marker, no registration', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      await unregisterTenantFromPooler('a-1', deps())
      expect(host.joined.has('a-1_default')).toBe(false)
      expect(host.tenants.has('a-1')).toBe(false)
    })
  })

  describe('C. switching the feature off removes the pooler on the next deploy, delete or sync', () => {
    const everything = () => [...host.containers.keys()].sort()

    it.each([
      ['a deploy of another project', () => registerTenantOnPooler(tenant('b-2'), deps({}))],
      ['a delete of another project', () => unregisterTenantFromPooler('b-2', deps({}))],
      ['a sync', () => syncExternalDb([tenant('a-1')], deps({}))],
      ['a deploy of the same project', () => registerTenantOnPooler(tenant('a-1'), deps({}))],
      ['a delete of the same project', () => unregisterTenantFromPooler('a-1', deps({}))],
    ])('%s with EXTERNAL_DB_HOST unset leaves no container and no published port', async (_name, act) => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      expect(everything()).toContain(POOLER_CONTAINER)
      await act()
      expect(everything()).toEqual([])
      expect(host.joined.size).toBe(0)
    })

    it('keeps the data: secrets and certificates survive, so switching on again works', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      await registerTenantOnPooler(tenant('b-2'), deps({}))
      await fs.stat(path.join(dir, 'pooler.env'))
      expect((await registerTenantOnPooler(tenant('a-1'), deps())).status).toBe('registered')
      expect(everything()).toContain(POOLER_CONTAINER)
    })

    it("never touches a foreign container that has the pooler's name", async () => {
      host.containers.set(POOLER_CONTAINER, { running: true, labels: {}, args: [] })
      await registerTenantOnPooler(tenant('b-2'), deps({}))
      expect(host.containers.has(POOLER_CONTAINER)).toBe(true)
    })

    it('a broken EXTERNAL_DB_HOST is not "off": nothing is removed, the error is reported', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      const r = await registerTenantOnPooler(tenant('b-2'), deps({ EXTERNAL_DB_HOST: 'bad host' }))
      expect(r.status).toBe('error')
      expect(everything()).toContain(POOLER_CONTAINER)
    })

    it("a delete with a broken EXTERNAL_DB_HOST still releases only that project's relay", async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      await registerTenantOnPooler(tenant('b-2'), deps())
      await unregisterTenantFromPooler('a-1', deps({ EXTERNAL_DB_HOST: 'bad host' }))
      expect(host.containers.has('a-1-xr')).toBe(false)
      expect(host.containers.has('b-2-xr')).toBe(true)
      expect(host.containers.has(POOLER_CONTAINER)).toBe(true)
    })

    it('feature off and nothing installed: no docker call that changes anything', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps({}))
      await unregisterTenantFromPooler('a-1', deps({}))
      expect(host.calls.every((c) => ['inspect', 'ps'].includes(c.args[0]))).toBe(true)
    })

    it('docker down while switching off does not throw into the caller', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      host.dockerDown = true
      await expect(registerTenantOnPooler(tenant('b-2'), deps({}))).resolves.toEqual({ status: 'disabled' })
      await expect(unregisterTenantFromPooler('b-2', deps({}))).resolves.toBeDefined()
    })
  })

  describe('D. the pooler metadata database and the images', () => {
    it('runs with no-new-privileges and forwarding off, like the pooler and the relays', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      const args = host.containers.get(POOLER_DB_CONTAINER)!.args.join(' ')
      expect(args).toContain('--security-opt no-new-privileges')
      expect(args).toContain('--sysctl net.ipv4.ip_forward=0')
      expect(args).toContain('--sysctl net.ipv6.conf.all.forwarding=0')
    })

    it('gets only its own password, in its own file, never the pooler.env', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      const args = host.containers.get(POOLER_DB_CONTAINER)!.args
      const envFile = args[args.indexOf('--env-file') + 1]
      expect(path.basename(envFile)).toBe('pooler-db.env')
      const lines = (await fs.readFile(envFile, 'utf8')).trim().split('\n')
      expect(lines).toHaveLength(1)
      expect(lines[0]).toMatch(/^POSTGRES_PASSWORD=[0-9a-f]{48}$/)
      expect((await fs.stat(envFile)).mode & 0o777).toBe(0o600)
      for (const k of ['VAULT_ENC_KEY', 'API_JWT_SECRET', 'SECRET_KEY_BASE', 'RELEASE_COOKIE']) {
        expect(args.join(' ')).not.toContain(k)
      }
    })

    it('an existing install gets its metadata database replaced with the hardened one, data volume kept', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      // Simulate an older container: same name and label, other fingerprint.
      host.containers.get(POOLER_DB_CONTAINER)!.labels['smbt.config'] = 'old'
      await registerTenantOnPooler(tenant('b-2'), deps())
      const args = host.containers.get(POOLER_DB_CONTAINER)!.args.join(' ')
      expect(args).toContain('--security-opt no-new-privileges')
      expect(args).toContain('smbt-shared-pooler-pgdata:/var/lib/postgresql/data')
      expect(host.calls.some((c) => c.args[0] === 'volume' && c.args[1] !== 'inspect')).toBe(false)
    })

    it('an unchanged metadata database is not replaced on every deploy or sync', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      const removals = () => host.calls.filter((c) => c.args[0] === 'rm' && c.args.includes(POOLER_DB_CONTAINER)).length
      const before = removals()
      await registerTenantOnPooler(tenant('b-2'), deps())
      await syncExternalDb([tenant('a-1'), tenant('b-2')], deps())
      expect(removals()).toBe(before)
    })

    it('the db run arguments are pure and carry the same lockdown', () => {
      const built = buildPoolerDbRunArgs('/x', '/x/pooler-db.env')
      expect(built.options.join(' ')).toContain('--security-opt no-new-privileges')
      expect(built.image).toEqual([POOLER_DB_IMAGE])
    })

    it.each([
      ['pooler', POOLER_IMAGE],
      ['pooler database', POOLER_DB_IMAGE],
      ['relay', RELAY_IMAGE],
    ])('the %s image is pinned by digest', (_n, image) => {
      expect(image).toMatch(/^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$/)
    })

    it('every container the feature starts uses a pinned image', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      for (const [name, c] of host.containers) {
        expect(c.args.join(' '), name).toMatch(/@sha256:[0-9a-f]{64}/)
      }
    })
  })

  describe('E. registration is all-or-nothing per step: never "registered" while db push is refused', () => {
    // Steps: 1 read the database name, 2 probe, 3 grant, 4 relay, 5 PUT. A tenant is `registered`
    // only after all five; a failure at step k leaves it unregistered (and a rerun completes it).
    const registeredAndUsable = (slug: string) => host.tenants.has(slug) && host.canCreate.has(`${slug}-db`)

    const injections: Array<[string, () => void, (c: string, a: string[]) => boolean]> = [
      ['database name unreadable', () => host.dbMissing.add('a-1-db'), () => false],
      ['grant fails', () => undefined, (_c, a) => a.includes('psql') && !a.includes('-tA')],
      ['relay cannot join the project network', () => host.failJoinFor.add('a-1_default'), () => false],
      ['pooler refuses the PUT', () => (host.apiStatusOverride = 500), () => false],
    ]

    it.each(injections)('%s: tenant not reported registered, nothing half-usable, rerun completes', async (_n, inject, failCall) => {
      inject()
      let failing = true
      const faulty: PoolerDeps = {
        ...deps(),
        run: async (c, a, o) => {
          if (failing && failCall(c, a)) return { code: 1, stdout: '', stderr: 'injected failure' }
          return host.run(c, a, o)
        },
      }
      const first = await registerTenantOnPooler(tenant('a-1'), faulty)
      expect(first.status).not.toBe('registered')
      expect(host.tenants.has('a-1')).toBe(false)
      // heal and rerun
      failing = false
      host.dbMissing.delete('a-1-db')
      host.failJoinFor.clear()
      host.apiStatusOverride = null
      const second = await registerTenantOnPooler(tenant('a-1'), faulty)
      expect(second.status).toBe('registered')
      expect(registeredAndUsable('a-1')).toBe(true)
    })

    it('a failing probe falls through to the grant: registered only once postgres can create', async () => {
      const probeDown: PoolerDeps = {
        ...deps(),
        run: async (c, a, o) =>
          a.includes('psql') && a.includes('-tA') ? { code: 1, stdout: '', stderr: 'injected' } : host.run(c, a, o),
      }
      expect((await registerTenantOnPooler(tenant('a-1'), probeDown)).status).toBe('registered')
      expect(registeredAndUsable('a-1')).toBe(true)
    })

    it('a registered tenant always has postgres able to create (grant is a prerequisite, not a side effect)', async () => {
      await registerTenantOnPooler(tenant('a-1'), deps())
      await registerTenantOnPooler(tenant('b-2'), deps())
      for (const s of host.tenants.keys()) expect(host.canCreate.has(`${s}-db`)).toBe(true)
    })

    it('registration never touches the API roles: no grant to anon/authenticated/service_role, no default privileges', async () => {
      host.dbEnv.set('a-1-db', ['POSTGRES_DB=supabase_multitenant'])
      await registerTenantOnPooler(tenant('a-1'), deps())
      await syncExternalDb([tenant('a-1')], deps())
      for (const c of host.psql) {
        expect(c.input).not.toMatch(/anon|authenticated|service_role|default privileges|all tables|all functions|all sequences/i)
      }
    })
  })
})
