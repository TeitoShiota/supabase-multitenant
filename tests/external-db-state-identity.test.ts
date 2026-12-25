import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  ensureSharedPooler,
  syncExternalDb,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { loadExternalDbConfig } from '../src/lib/external-db'
import { MetadataModel, makeTlsPair } from './helpers/pooler-metadata'

/**
 * Card H (#164), round 6 finding L, builder side. Class: "the panel's view of the pooler (pooler.env,
 * tenant markers, certificate paths: all under or beside DATA_PATH) and the state the pooler really
 * runs on (rows in the metadata volume, its migrations, the certificate it serves) drift apart".
 * The reviewer's tests (external-db-review-r6) pin the outcomes; these pin the order of the steps,
 * the failure of each step, and the path-identity cells of the certificate files.
 */
class Host {
  meta = new MetadataModel()
  containers = new Map<string, { running: boolean; labels: Record<string, string>; args: string[] }>()
  networks = new Set<string>()
  volume = false
  tenants = new Map<string, true>()
  calls: Array<{ command: string; args: string[]; input?: string }> = []
  /** Return true to make that call fail (failure injection, one entry per step). */
  failWhen: (command: string, args: string[], input: string) => boolean = () => false

  run: PoolerDeps['run'] = async (command, args, options) => {
    const input = options?.input ?? ''
    this.calls.push({ command, args, input })
    const ok = (stdout = ''): CommandResult => ({ code: 0, stdout, stderr: '' })
    const fail = (stderr: string): CommandResult => ({ code: 1, stdout: '', stderr })
    if (this.failWhen(command, args, input)) return fail('injected')
    if (command === 'openssl') {
      const r = spawnSync('openssl', args, { encoding: 'utf8' })
      return { code: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
    }
    const [sub, ...rest] = args
    switch (sub) {
      case 'image':
      case 'pull':
        return ok()
      case 'volume':
        return this.volume ? ok('[]') : fail('No such volume')
      case 'network':
        if (rest[0] === 'inspect') return this.networks.has(rest[1]) ? ok() : fail('no network')
        if (rest[0] === 'create') this.networks.add(rest[1])
        return ok()
      case 'inspect': {
        const name = rest[rest.length - 1]
        if (rest.includes('--format')) return ok('PATH=/usr/bin\nPOSTGRES_DB=supabase_multitenant')
        const c = this.containers.get(name)
        if (!c) return fail('No such object')
        if (rest[1].includes('Health')) return ok(c.running ? 'healthy' : 'exited')
        return ok(`${c.running}|${c.labels['smbt.managed'] ?? ''}|${c.labels['smbt.config'] ?? ''}`)
      }
      case 'ps':
        return ok('')
      case 'create':
      case 'run': {
        const name = args[args.indexOf('--name') + 1]
        if (this.containers.has(name)) return fail('Conflict')
        const labels: Record<string, string> = {}
        args.forEach((a, i) => {
          if (a === '--label') labels[args[i + 1].split('=')[0]] = args[i + 1].split('=').slice(1).join('=')
        })
        this.containers.set(name, { running: sub === 'run', labels, args })
        if (name === POOLER_DB_CONTAINER) this.volume = true
        return ok('id')
      }
      case 'start':
      case 'restart': {
        const c = this.containers.get(rest[rest.length - 1])
        if (!c) return fail('No such container')
        c.running = true
        if (rest[rest.length - 1] === POOLER_CONTAINER) this.meta.migrated = true // the pooler migrates at start
        return ok()
      }
      case 'rm':
        return this.containers.delete(rest[rest.length - 1]) ? ok() : fail('No such container')
      case 'exec': {
        if (rest.includes('pg_isready')) return ok()
        if (rest.includes('psql')) {
          if (rest[rest.indexOf('-i') + 1] === POOLER_DB_CONTAINER) {
            if (/^alter role supavisor/.test(input)) return ok('ALTER ROLE')
            return this.meta.run(input) ?? fail('unmodelled')
          }
          return ok(input.startsWith('select has_database_privilege') ? 't\n' : 'GRANT')
        }
        const method = /request = "(\w+)"/.exec(input)?.[1]
        const slug = (/url = "([^"]+)"/.exec(input)?.[1] ?? '').split('/').pop() as string
        let status = 404
        if (method === 'PUT') {
          this.tenants.set(slug, true)
          status = 201
        } else if (method === 'GET') status = this.tenants.has(slug) ? 200 : 404
        return ok(`\n${status}`)
      }
    }
    return fail(`unexpected docker ${args.join(' ')}`)
  }

  poolerRuns() {
    return this.calls.filter((c) => c.command === 'docker' && c.args[0] === 'run' && c.args.includes(POOLER_CONTAINER))
  }
}

const ON = { EXTERNAL_DB_HOST: 'db.example.test' }
const tenant = (slug: string) => ({ slug, env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: '5432' } })

describe('external database access: stored-state identity (#164, round 6 finding L)', () => {
  let root: string
  let dir: string
  let host: Host
  const deps = (env: Record<string, string> = ON): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir })
  const projects = [tenant('a-1'), tenant('b-2')]

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-id-'))
    dir = path.join(root, 'pooler')
    host = new Host()
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  it('the identity record holds a one-way check of the vault key, never the key, and only hex reaches SQL', async () => {
    await syncExternalDb(projects, deps())
    const env = await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')
    const vault = /^VAULT_ENC_KEY=(.*)$/m.exec(env)![1]
    for (const c of host.calls) expect(`${c.args.join(' ')} ${c.input ?? ''}`).not.toContain(vault)
    const inserts = host.meta.statements.filter((s) => s.startsWith('insert into smbt.state'))
    expect(inserts).toHaveLength(1)
    expect(inserts[0]).toMatch(/values \(1, '[0-9a-f]{64}', '[0-9a-f]{32}'\)/)
  })

  it('an unchanged pooler writes nothing again and replaces nothing (no identity churn)', async () => {
    await syncExternalDb(projects, deps())
    const runs = host.poolerRuns().length
    const inserts = host.meta.statements.filter((s) => s.startsWith('insert')).length
    const second = await syncExternalDb(projects, deps())
    expect(second.unchanged.sort()).toEqual(['a-1', 'b-2'])
    expect(host.poolerRuns().length).toBe(runs)
    expect(host.meta.statements.filter((s) => s.startsWith('insert')).length).toBe(inserts)
  })

  it('an empty volume under a running pooler restarts the pooler once, and not again afterwards', async () => {
    await syncExternalDb(projects, deps())
    host.meta.reset()
    host.tenants.clear()
    const since = host.calls.length
    const r = await syncExternalDb(projects, deps())
    expect(r.skipped).toEqual([])
    expect(host.calls.slice(since).filter((c) => c.args[0] === 'restart' && c.args.includes(POOLER_CONTAINER))).toHaveLength(1)
    const again = host.calls.length
    await syncExternalDb(projects, deps())
    expect(host.calls.slice(again).filter((c) => c.args[0] === 'restart')).toEqual([])
  })

  describe('failure injection: every step either completes or leaves the old record, and a rerun heals', () => {
    const steps: Array<[string, (c: string, a: string[], i: string) => boolean]> = [
      ['reading the identity record', (_c, _a, i) => i.startsWith('create schema if not exists smbt')],
      ['the migration check', (_c, _a, i) => i.includes("to_regclass('_supavisor.tenants')")],
      ['the restart that migrates', (c, a) => c === 'docker' && a[0] === 'restart'],
      ['writing the identity record', (_c, _a, i) => i.startsWith('insert into smbt.state')],
    ]
    it.each(steps)('%s fails -> the call fails, nothing is reported registered, a rerun heals', async (_n, when) => {
      await syncExternalDb(projects, deps())
      host.meta.reset() // the volume was emptied under the running pooler
      host.tenants.clear()
      host.failWhen = when
      await expect(syncExternalDb(projects, deps())).rejects.toThrow() // never "registered" on top of an unhealed pooler
      expect(host.tenants.size).toBe(0)
      host.failWhen = () => false
      const healed = await syncExternalDb(projects, deps())
      expect(healed.skipped).toEqual([])
      expect([...healed.registered, ...healed.unchanged].sort()).toEqual(['a-1', 'b-2'])
      expect([...host.tenants.keys()].sort()).toEqual(['a-1', 'b-2'])
      expect(host.meta.record).not.toBeNull()
    })
  })

  describe('operator TLS files: path identity, lexical and resolved', () => {
    let tls: string
    const envFor = (cert: string, key: string) => ({ ...ON, EXTERNAL_DB_TLS_CERT_PATH: cert, EXTERNAL_DB_TLS_KEY_PATH: key })
    const ensure = (cert: string, key: string) => {
      const env = envFor(cert, key)
      return ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))
    }
    const mounted = () => host.containers.get(POOLER_CONTAINER)!.args.filter((a) => a.endsWith(':ro') && a.includes('/etc/pooler-tls/'))

    beforeEach(async () => {
      tls = await fs.realpath(await fs.mkdtemp(path.join(root, 'tls-')))
    })

    it('a link leaf is mounted as its resolved path, so a later link flip cannot swap the checked pair', async () => {
      const a = makeTlsPair(tls, 'a')
      const b = makeTlsPair(tls, 'b')
      await fs.symlink(a.cert, path.join(tls, 'live.crt'))
      await fs.symlink(a.key, path.join(tls, 'live.key'))
      await ensure(path.join(tls, 'live.crt'), path.join(tls, 'live.key'))
      expect(mounted().join(' ')).toContain(`${a.cert}:/etc/pooler-tls/cert.pem:ro`)
      expect(mounted().join(' ')).toContain(`${a.key}:/etc/pooler-tls/key.pem:ro`)
      // renewal by flipping both links to the new pair: the pooler is replaced by the new pair
      await fs.rm(path.join(tls, 'live.crt'))
      await fs.rm(path.join(tls, 'live.key'))
      await fs.symlink(b.cert, path.join(tls, 'live.crt'))
      await fs.symlink(b.key, path.join(tls, 'live.key'))
      const r = await ensure(path.join(tls, 'live.crt'), path.join(tls, 'live.key'))
      expect(r.recreated).toBe(true)
      expect(mounted().join(' ')).toContain(`${b.cert}:/etc/pooler-tls/cert.pem:ro`)
    })

    it('an intermediate directory link and a link to a link are resolved the same way', async () => {
      const a = makeTlsPair(tls, 'a')
      await fs.symlink(tls, path.join(root, 'dirlink'))
      await fs.symlink(a.cert, path.join(tls, 'hop1.crt'))
      await fs.symlink(path.join(tls, 'hop1.crt'), path.join(tls, 'hop2.crt'))
      await ensure(path.join(root, 'dirlink', 'hop2.crt'), path.join(root, 'dirlink', 'a.key'))
      expect(mounted().join(' ')).toContain(`${a.cert}:/etc/pooler-tls/cert.pem:ro`)
      expect(mounted().join(' ')).toContain(`${a.key}:/etc/pooler-tls/key.pem:ro`)
    })

    it('a mismatched pair: the same cell with a symlinked leaf is refused and the working pooler stays', async () => {
      const a = makeTlsPair(tls, 'a')
      const b = makeTlsPair(tls, 'b')
      await ensure(a.cert, a.key)
      const before = host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']
      await fs.symlink(b.key, path.join(tls, 'other.key'))
      await expect(ensure(a.cert, path.join(tls, 'other.key'))).rejects.toThrow(/do not belong together/)
      expect(host.containers.get(POOLER_CONTAINER)!.labels['smbt.config']).toBe(before)
      expect(host.containers.get(POOLER_CONTAINER)!.running).toBe(true)
    })

    it('an encrypted key is refused with a message that says so, not a crash loop', async () => {
      const a = makeTlsPair(tls, 'a')
      await fs.writeFile(path.join(tls, 'enc.key'), '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n')
      await expect(ensure(a.cert, path.join(tls, 'enc.key'))).rejects.toThrow(/not a usable private key/)
      expect(host.calls.filter((c) => c.command === 'docker' && ['run', 'create', 'rm'].includes(c.args[0]))).toEqual([])
    })

    it('nothing is mutated before the files are checked: no secrets file, no network, no container', async () => {
      await expect(ensure(path.join(tls, 'missing.crt'), path.join(tls, 'missing.key'))).rejects.toThrow(/Cannot read the certificate/)
      expect(host.containers.size).toBe(0)
      expect(host.networks.size).toBe(0)
    })

    it('the error names paths, never file content', async () => {
      const a = makeTlsPair(tls, 'a')
      await fs.writeFile(path.join(tls, 'junk.crt'), 'TOP-SECRET-LOOKING-CONTENT\n')
      const err = await ensure(path.join(tls, 'junk.crt'), a.key).catch((e: Error) => e)
      expect((err as Error).message).toContain('junk.crt')
      expect((err as Error).message).not.toContain('TOP-SECRET')
    })
  })
})

describe('external database access: hostile identity records (#164, round 6 self-attack)', () => {
  let root: string
  let dir: string
  let host: Host
  const deps = (): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env: ON, dir })

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-idh-'))
    dir = path.join(root, 'pooler')
    host = new Host()
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  it.each([
    ['a record with a short identity', 'a'.repeat(64) + ' short'],
    ['a record with an identity that carries SQL', 'a'.repeat(64) + " x'; drop table smbt.state;--"],
    ['a record with extra columns', 'a'.repeat(64) + ' ' + 'b'.repeat(32) + ' extra'],
    ['a record that is only whitespace-separated garbage', '\u0000\u0001 \u0002'],
  ])('%s is replaced by a fresh identity, never echoed into a statement', async (_n, text) => {
    await syncExternalDb([tenant('a-1')], deps())
    const [check, id] = [host.meta.record!.check, host.meta.record!.identity]
    // The model hands the panel this text as the stored row.
    const realRun = host.meta.run.bind(host.meta)
    host.meta.run = (input: string) => (input.startsWith('create schema') ? { code: 0, stdout: text, stderr: '' } : realRun(input))
    const r = await syncExternalDb([tenant('a-1')], deps())
    expect(r.skipped).toEqual([])
    expect(r.unchanged).toEqual([]) // re-registered under a new identity
    expect(host.meta.record!.identity).not.toBe(id)
    expect(host.meta.record!.check).toBe(check)
    for (const s of host.meta.statements) expect(s).not.toContain('drop table')
  })

  it('two concurrent ensures write one identity and replace the pooler once', async () => {
    const cfg = loadExternalDbConfig(ON)!
    const [a, b] = await Promise.all([ensureSharedPooler(cfg, deps()), ensureSharedPooler(cfg, deps())])
    expect(a.markerKey).toBe(b.markerKey)
    expect(host.poolerRuns()).toHaveLength(1)
    expect(host.meta.statements.filter((s) => s.startsWith('insert'))).toHaveLength(1)
  })

  it('the metadata database refusing the statements (a foreign volume) fails the call with no secret in the message', async () => {
    host.failWhen = (_c, a, i) => a.includes('psql') && i.startsWith('create schema if not exists smbt')
    const err = await ensureSharedPooler(loadExternalDbConfig(ON)!, deps()).catch((e: Error) => e)
    expect(err).toBeInstanceOf(Error)
    const env = await fs.readFile(path.join(dir, 'pooler.env'), 'utf8')
    for (const key of ['VAULT_ENC_KEY', 'API_JWT_SECRET', 'POSTGRES_PASSWORD']) {
      expect((err as Error).message).not.toContain(new RegExp(`^${key}=(.*)$`, 'm').exec(env)![1])
    }
  })
})
