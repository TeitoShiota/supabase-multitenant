import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  POOLER_DB_VOLUME,
  ensureSharedPooler,
  syncExternalDb,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { loadExternalDbConfig } from '../src/lib/external-db'
import { MetadataModel } from './helpers/pooler-metadata'

/**
 * Reviewer attack cases, round 6, for external database access (#164).
 *
 * Class: "the panel's view of the pooler state (pooler.env, tenant markers, certificate files, all
 * under DATA_PATH) and the state the pooler really runs on (rows in the metadata volume, its
 * migrations, the certificate it serves) can diverge in BOTH directions". Round 5 fixed one cell
 * (pooler.env lost, volume kept). Measured live on supavisor 2.10.6 (h-rev6 logs):
 * - an OLDER pooler.env restored from a DATA_PATH backup, next to rows written under a newer vault
 *   key: GET still answers 200, the backup's markers match, so every tenant is reported "unchanged"
 *   while every login dies (`PgSASLprep.scram_normalize` on an undecryptable password), for ever;
 * - the metadata volume recreated empty while the pooler, pooler.env and markers survive: the pooler
 *   runs its migrations only at start, so every PUT answers 500 on every sync, for ever;
 * - a certificate and key that do not belong together (a renewal read between two link flips) or a
 *   file that is not a certificate: the running pooler is replaced anyway; the mismatched pair is
 *   reported registered/unchanged while every TLS handshake fails, the garbage one crash-loops behind
 *   a 96 s "did not become ready".
 *
 * The fake models exactly what was measured. The ASSERTIONS are the contract; a fix may extend the
 * fake to model its own mechanism (a key/identity record in the metadata database, a restart of the
 * pooler), but must not weaken an assertion.
 */
class FakeHost {
  meta = new MetadataModel()
  containers = new Map<string, { running: boolean; labels: Record<string, string>; args: string[] }>()
  networks = new Set<string>()
  volumePassword: string | null = null
  /** Volume identity; bumps when the volume is created again. */
  volumeGeneration = 0
  /** Tenant rows in the metadata volume: slug -> the VAULT_ENC_KEY the pooler had when it wrote them. */
  rows = new Map<string, string>()
  /** The pooler ran its migrations against the current volume (only happens when the pooler starts). */
  migrated = false
  calls: Array<{ command: string; args: string[]; input?: string }> = []
  puts: string[] = []

  private async envFileValue(args: string[], key: string): Promise<string> {
    const file = args[args.indexOf('--env-file') + 1]
    const text = await fs.readFile(file, 'utf8').catch(() => '')
    return new RegExp(`^${key}=(.*)$`, 'm').exec(text)?.[1] ?? ''
  }

  /** The vault key the RUNNING pooler holds (read when it was created, like --env-file). */
  poolerKey = ''

  dropVolume() {
    this.volumePassword = null
    this.rows.clear()
    this.migrated = false
    this.meta.reset()
    this.containers.delete(POOLER_DB_CONTAINER)
  }

  /** Could a client log in as postgres.<slug> through the pooler right now? */
  usable(slug: string): boolean {
    const pooler = this.containers.get(POOLER_CONTAINER)
    return Boolean(pooler?.running) && this.rows.get(slug) === this.poolerKey && this.poolerKey !== ''
  }

  private async poolerStarted() {
    const c = this.containers.get(POOLER_CONTAINER)!
    this.poolerKey = await this.envFileValue(c.args, 'VAULT_ENC_KEY')
    if (this.volumePassword !== null && (await this.poolerHealthy())) this.migrated = true
  }

  private async poolerHealthy(): Promise<boolean> {
    const c = this.containers.get(POOLER_CONTAINER)
    if (!c?.running || this.volumePassword === null) return false
    const url = await this.envFileValue(c.args, 'DATABASE_URL')
    return url.includes(`:${this.volumePassword}@`)
  }

  run: PoolerDeps['run'] = async (command, args, options) => {
    this.calls.push({ command, args, input: options?.input })
    const ok = (stdout = ''): CommandResult => ({ code: 0, stdout, stderr: '' })
    const fail = (stderr: string): CommandResult => ({ code: 1, stdout: '', stderr })
    if (command === 'openssl') {
      // Real openssl: certificate checks must see real files.
      const r = spawnSync('openssl', args, { input: options?.input, encoding: 'utf8' })
      return { code: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
    }
    const [sub, ...rest] = args
    switch (sub) {
      case 'image':
      case 'pull':
        return ok()
      case 'volume':
        if (rest[0] === 'inspect') {
          return this.volumePassword !== null ? ok(`[{"Name":"${POOLER_DB_VOLUME}","CreatedAt":"gen-${this.volumeGeneration}"}]`) : fail('No such volume')
        }
        return ok()
      case 'network': {
        if (rest[0] === 'inspect') return this.networks.has(rest[1]) ? ok() : fail('No such network')
        if (rest[0] === 'create') this.networks.add(rest[1])
        return ok()
      }
      case 'inspect': {
        const name = rest[rest.length - 1]
        if (rest.includes('--format')) return ok('PATH=/usr/bin\nPOSTGRES_DB=supabase_multitenant')
        const c = this.containers.get(name)
        if (!c) return fail('No such object')
        if (rest[1].includes('Health')) {
          if (name !== POOLER_CONTAINER) return ok('healthy')
          return ok((await this.poolerHealthy()) ? 'healthy' : 'unhealthy')
        }
        return ok(`${c.running}|${c.labels['smbt.managed'] ?? ''}|${c.labels['smbt.config'] ?? ''}`)
      }
      case 'ps':
        return ok('')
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
        if (name === POOLER_DB_CONTAINER && this.volumePassword === null) {
          this.volumePassword = await this.envFileValue(args, 'POSTGRES_PASSWORD')
          this.volumeGeneration++
        }
        if (name === POOLER_CONTAINER && sub === 'run') await this.poolerStarted()
        return ok('id')
      }
      case 'start':
      case 'restart': {
        const target = rest[rest.length - 1]
        const c = this.containers.get(target)
        if (!c) return fail('No such container')
        c.running = true
        if (target === POOLER_CONTAINER) await this.poolerStarted()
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
        return this.containers.delete(gone) ? ok() : fail(`No such container: ${gone}`)
      }
      case 'exec': {
        if (rest.includes('pg_isready')) return ok()
        if (rest.includes('psql')) {
          const target = rest[rest.indexOf('-i') + 1]
          const input = options?.input ?? ''
          if (target === POOLER_DB_CONTAINER) {
            const m = /^alter role supavisor password '([A-Za-z0-9]+)';/.exec(input)
            if (m) {
              this.volumePassword = m[1]
              return ok('ALTER ROLE')
            }
            if (input.includes("to_regclass('_supavisor.tenants')")) return ok(this.migrated ? '1' : '0')
            const identity = this.meta.run(input)
            if (identity) return identity
            return fail(`fake: unmodelled metadata statement (extend the fake): ${input.slice(0, 80)}`)
          }
          return ok(input.startsWith('select pg_catalog.has_database_privilege') ? 't\n' : 'GRANT')
        }
        if (rest.includes('curl')) return this.curl(options?.input ?? '')
        return fail(`fake: unmodelled exec ${rest.join(' ')}`)
      }
    }
    return fail(`unexpected docker ${args.join(' ')}`)
  }

  private curl(config: string): CommandResult {
    const method = /request = "(\w+)"/.exec(config)?.[1]
    const slug = (/url = "([^"]+)"/.exec(config)?.[1] ?? '').split('/').pop() as string
    let status = 404
    if (!this.migrated) status = 500 // no tables in an unmigrated metadata database
    else if (method === 'PUT') {
      this.puts.push(slug)
      this.rows.set(slug, this.poolerKey)
      status = 201
    } else if (method === 'GET') {
      // Measured: GET answers 200 for a row written under another vault key.
      status = this.rows.has(slug) ? 200 : 404
    } else if (method === 'DELETE') {
      status = this.rows.delete(slug) ? 204 : 404
    }
    return { code: 0, stdout: `\n${status}`, stderr: '' }
  }
}

const ON = { EXTERNAL_DB_HOST: 'db.example.test' }
const tenant = (slug: string) => ({ slug, env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: '5432' } })

describe('external database access: panel state vs pooler state (#164, reviewer round 6)', () => {
  let root: string
  let dir: string
  let host: FakeHost
  const deps = (env: Record<string, string> = ON): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })
  const projects = [tenant('a-1'), tenant('b-2')]

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r6-'))
    dir = path.join(root, 'pooler')
    host = new FakeHost()
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  it('positive control: a first sync makes every tenant usable, a second leaves them unchanged', async () => {
    const first = await syncExternalDb(projects, deps())
    expect(first.registered.sort()).toEqual(['a-1', 'b-2'])
    expect(host.usable('a-1') && host.usable('b-2')).toBe(true)
    expect((await syncExternalDb(projects, deps())).unchanged.sort()).toEqual(['a-1', 'b-2'])
  })

  it('an older pooler.env restored from a backup (rows written under a newer key) does not leave tenants "unchanged" and dead', async () => {
    await syncExternalDb(projects, deps())
    const backup = path.join(root, 'backup')
    await fs.cp(dir, backup, { recursive: true }) // DATA_PATH backup: pooler.env K1 + markers K1
    await fs.rm(path.join(dir, 'pooler.env')) // later lost; regenerated as K2; rows rewritten under K2
    await syncExternalDb(projects, deps())
    expect(host.usable('a-1') && host.usable('b-2')).toBe(true)
    // Restore the older backup.
    await fs.rm(dir, { recursive: true, force: true })
    await fs.cp(backup, dir, { recursive: true })
    const result = await syncExternalDb(projects, deps())
    expect(result.unchanged).toEqual([])
    expect(host.usable('a-1')).toBe(true)
    expect(host.usable('b-2')).toBe(true)
  })

  it('after that restore, one project deploy also leaves that project usable (not "unchanged")', async () => {
    await syncExternalDb(projects, deps())
    const backup = path.join(root, 'backup')
    await fs.cp(dir, backup, { recursive: true })
    await fs.rm(path.join(dir, 'pooler.env'))
    await syncExternalDb(projects, deps())
    await fs.rm(dir, { recursive: true, force: true })
    await fs.cp(backup, dir, { recursive: true })
    const one = await syncExternalDb([tenant('a-1')], deps())
    expect(one.unchanged).toEqual([])
    expect(host.usable('a-1')).toBe(true)
  })

  it('a metadata volume recreated empty under a surviving pooler is migrated and every tenant registered again', async () => {
    await syncExternalDb(projects, deps())
    host.dropVolume() // operator removed the db container and the volume; pooler, pooler.env, markers survive
    const result = await syncExternalDb(projects, deps())
    expect(result.skipped).toEqual([])
    expect(host.usable('a-1') && host.usable('b-2')).toBe(true)
    // and it stays that way on the next sync
    const again = await syncExternalDb(projects, deps())
    expect(again.skipped).toEqual([])
  })

  it('a metadata volume recreated while the pooler is stopped is also healed by one sync', async () => {
    await syncExternalDb(projects, deps())
    host.containers.get(POOLER_CONTAINER)!.running = false
    host.dropVolume()
    const result = await syncExternalDb(projects, deps())
    expect(result.skipped).toEqual([])
    expect(host.usable('a-1') && host.usable('b-2')).toBe(true)
  })
})

describe('external database access: operator TLS files are checked before the running pooler is replaced (#164, reviewer round 6)', () => {
  let root: string
  let host: FakeHost
  let tls: string
  const deps = (env: Record<string, string>): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir: path.join(root, 'pooler') })
  const envFor = (cert: string, key: string) => ({ ...ON, EXTERNAL_DB_TLS_CERT_PATH: cert, EXTERNAL_DB_TLS_KEY_PATH: key })
  const gen = (name: string) => {
    const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=db.example.test', '-addext', 'subjectAltName=DNS:db.example.test',
      '-keyout', path.join(tls, `${name}.key`), '-out', path.join(tls, `${name}.crt`)], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr)
  }
  const mutatingPooler = (since: number) =>
    host.calls.slice(since).filter((c) => c.command === 'docker' && ['run', 'rm', 'create'].includes(c.args[0]) && c.args.join(' ').includes(POOLER_CONTAINER) && !c.args.join(' ').includes(POOLER_DB_CONTAINER))

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r6-tls-'))
    tls = path.join(root, 'tls')
    await fs.mkdir(tls)
    host = new FakeHost()
    gen('one')
    gen('two')
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  it('positive control: a renewed, matching pair replaces the pooler', async () => {
    await ensureSharedPooler(loadExternalDbConfig(envFor(path.join(tls, 'one.crt'), path.join(tls, 'one.key')))!, deps(envFor(path.join(tls, 'one.crt'), path.join(tls, 'one.key'))))
    const since = host.calls.length
    const env = envFor(path.join(tls, 'two.crt'), path.join(tls, 'two.key'))
    const r = await ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))
    expect(r.recreated).toBe(true)
    expect(mutatingPooler(since).length).toBeGreaterThan(0)
  })

  const broken: Array<[string, (t: string) => Promise<[string, string]>]> = [
    ['a certificate with the key of another certificate (renewal read between two link flips)', async (t) => [path.join(t, 'one.crt'), path.join(t, 'two.key')]],
    ['a file that is not a certificate', async (t) => {
      await fs.writeFile(path.join(t, 'junk.crt'), 'not a certificate\n')
      return [path.join(t, 'junk.crt'), path.join(t, 'one.key')]
    }],
    ['a key file that is not a key', async (t) => {
      await fs.writeFile(path.join(t, 'junk.key'), 'not a key\n')
      return [path.join(t, 'one.crt'), path.join(t, 'junk.key')]
    }],
    ['an empty certificate file', async (t) => {
      await fs.writeFile(path.join(t, 'empty.crt'), '')
      return [path.join(t, 'empty.crt'), path.join(t, 'one.key')]
    }],
    // Path-identity controls (held on HEAD): dangling link, link loop, directory.
    ['a dangling certificate link', async (t) => {
      await fs.symlink(path.join(t, 'missing.crt'), path.join(t, 'dangle.crt'))
      return [path.join(t, 'dangle.crt'), path.join(t, 'one.key')]
    }],
    ['a certificate link loop', async (t) => {
      await fs.symlink(path.join(t, 'loop2.crt'), path.join(t, 'loop1.crt'))
      await fs.symlink(path.join(t, 'loop1.crt'), path.join(t, 'loop2.crt'))
      return [path.join(t, 'loop1.crt'), path.join(t, 'one.key')]
    }],
    ['a directory as the certificate', async (t) => [t, path.join(t, 'one.key')]],
  ]

  it.each(broken)('%s is refused with the path named, and the working pooler is left running', async (_label, make) => {
    const good = envFor(path.join(tls, 'one.crt'), path.join(tls, 'one.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    const before = host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']
    const [cert, key] = await make(tls)
    const env = envFor(cert, key)
    const since = host.calls.length
    const t0 = Date.now()
    await expect(ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))).rejects.toThrow(/cert|key/i)
    expect(Date.now() - t0).toBeLessThan(10_000)
    expect(mutatingPooler(since)).toEqual([])
    expect(host.containers.get(POOLER_CONTAINER)?.running).toBe(true)
    expect(host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']).toBe(before)
  })
})
