import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import {
  CONFIG_LABEL,
  POOLER_CONTAINER,
  POOLER_PREVIOUS,
  ensureSharedPooler,
  readOperatorTls,
  registerTenantOnPooler,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { loadExternalDbConfig } from '../src/lib/external-db'
import { MetadataModel } from './helpers/pooler-metadata'

/**
 * Card H (#164), review round 11, second file (the first one holds the leaf-copy cells).
 *
 * F. Class: "a superuser session in a tenant database resolves names through a search path the
 *    tenant can write to". Registration asks the project's database, as `supabase_admin`, whether
 *    `postgres` may create (`has_database_privilege(...)`, `has_schema_privilege(...)`), without a
 *    schema name. Measured on supabase/postgres 17.6.1.136: the search path of `supabase_admin` is
 *    `"$user", public, auth, extensions`; the project's own `postgres` role (not a superuser) may
 *    create in `extensions` from the start, and in `public` and a schema named `supabase_admin` once
 *    registration has granted it CREATE. A function `(text, text, text)` of the same name wins over
 *    the catalog's `(name, text, text)` for string literals, so the next deploy or sync runs the
 *    tenant's function as a superuser (2 log rows `supabase_admin super=true`; 0 rows when the
 *    calls name `pg_catalog`). The unit test pins the statement shape only; the measurement is the
 *    script named in the review comment, not this file.
 * B. Class: "which blocks count as trust anchors" (same rule as the leaf-copy cells). "The issuer is
 *    in the file" is decided by subject name alone, so a self-signed block that only shares the
 *    root's name (a re-keyed or stale root) hides the missing issuer and a chain every root-holding
 *    client accepts is refused. Each cell is judged by OpenSSL with only the private root trusted
 *    first. Not run against the pooler or a client.
 * C. Class: "the refusal names a reason that was not measured". When the openssl command gives no
 *    verdict (it is killed by the time limit, or it does not know an option) the operator reads
 *    "the chain does not verify ... serve the full chain, leaf first" for a correct chain.
 * P. Class: "replace order, state x event": a kept previous pooler next to a new pooler that is not
 *    healthy (the panel process died during the health wait). The next call removes the previous
 *    pooler before it knows the current one works, so the roll-back has nothing to restore.
 *
 * The fake below is copied from round 4 (see its notes). Fixes may extend it; they must not weaken
 * an assertion.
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

describe('external database access: review round 11 (#164)', () => {
  let dir: string
  let host: FakeHost

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-rv11-'))
    host = new FakeHost()
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  describe('F: statements sent to a project database as a superuser', () => {
    const deps = (): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env: ON, dir })
    /** True when the session cannot resolve a name through a schema the tenant may write to. */
    const pinned = (call: { args: string[]; input?: string }) =>
      /search_path\s*=\s*pg_catalog\b(?!\s*,)/.test(call.args.join(' ')) ||
      /^\s*set\s+(local\s+)?search_path\s*(=|to)\s*pg_catalog\s*;/i.test(call.input ?? '')

    it('names the catalog schema for every function it calls (or pins the search path to it)', async () => {
      expect((await registerTenantOnPooler(tenant('f-1'), deps())).status).toBe('registered')
      const sessions = host.calls.filter(
        (c) => c.command === 'docker' && c.args[0] === 'exec' && c.args.includes('psql') && c.args.includes('supabase_admin')
      )
      expect(sessions.length).toBeGreaterThan(0)
      const unsafe: string[] = []
      for (const call of sessions) {
        if (pinned(call)) continue
        const inlineAt = call.args.findIndex((a) => a === '-c' || a === '-tAc' || a === '-Atc')
        const sql = `${inlineAt >= 0 ? call.args[inlineAt + 1] : ''}\n${call.input ?? ''}`.toLowerCase()
        for (const m of sql.matchAll(/(?<![.\w"])([a-z_][a-z0-9_]*)\s*\(/g)) unsafe.push(`${m[1]}(…) without a schema`)
        for (const m of sql.matchAll(/([a-z_][a-z0-9_]*)\s*\.\s*([a-z_][a-z0-9_]*)\s*\(/g)) {
          if (m[1] !== 'pg_catalog') unsafe.push(`${m[1]}.${m[2]}(…)`)
        }
      }
      expect(unsafe).toEqual([])
    })
  })

  describe('P: a kept previous pooler next to a new pooler that is not healthy', () => {
    const A = { ...ON }
    const B = { ...ON, EXTERNAL_DB_SESSION_PORT: '15432' }
    let dead = false
    let killOnSleep = false
    const deps = (env: Record<string, string>): PoolerDeps => ({
      run: (command, args, options) => {
        if (dead) return Promise.reject(new Error('the panel process is gone'))
        return host.run(command, args, options)
      },
      sleep: async () => {
        if (killOnSleep) {
          dead = true
          throw new Error('the panel process is gone')
        }
      },
      env,
      dir,
    })
    const label = () => host.containers.get(POOLER_CONTAINER)?.labels[CONFIG_LABEL]

    beforeEach(() => {
      dead = false
      killOnSleep = false
    })

    it('control: a new pooler that never gets healthy is rolled back to the old one', async () => {
      await ensureSharedPooler(loadExternalDbConfig(A)!, deps(A))
      const old = label()
      host.unhealthy = true
      await expect(ensureSharedPooler(loadExternalDbConfig(B)!, deps(B))).rejects.toThrow()
      expect(label()).toBe(old)
      expect(host.containers.get(POOLER_CONTAINER)?.running).toBe(true)
      expect(host.containers.has(POOLER_PREVIOUS)).toBe(false)
    })

    it('the panel dies during the health wait: the next call still ends with the old pooler serving', async () => {
      await ensureSharedPooler(loadExternalDbConfig(A)!, deps(A))
      const old = label()
      expect(old).toBeTruthy()
      host.unhealthy = true
      killOnSleep = true
      await expect(ensureSharedPooler(loadExternalDbConfig(B)!, deps(B))).rejects.toThrow()
      // what a killed process leaves behind: the old pooler stopped under the other name, the new one not healthy
      expect(host.containers.get(POOLER_PREVIOUS)?.labels[CONFIG_LABEL]).toBe(old)
      expect(label()).not.toBe(old)
      // the panel starts again; the new pooler is still not healthy
      dead = false
      killOnSleep = false
      await expect(ensureSharedPooler(loadExternalDbConfig(B)!, deps(B))).rejects.toThrow()
      expect(label()).toBe(old)
      expect(host.containers.get(POOLER_CONTAINER)?.running).toBe(true)
    })
  })
})

describe('operator certificate: review round 11, anchors and reasons (#164)', () => {
  const HOST = 'db.example.test'
  let root: string
  let serial = 4000
  const p = (name: string) => path.join(root, name)
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`)
  }
  const CA = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign']
  const LEAF = ['basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment', 'extendedKeyUsage=serverAuth', `subjectAltName=DNS:${HOST}`]
  const KEYID = ['subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  const EXT = ['[ca]', ...CA, ...KEYID, '[canokid]', ...CA, '[leaf]', ...LEAF, ...KEYID, '[leafnokid]', ...LEAF, ''].join('\n')
  const request = (name: string, subject: string) =>
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', subject, '-keyout', p(`${name}.key`), '-out', p(`${name}.csr`)])
  const sign = (name: string, issuer: string, sec: string) =>
    ossl(['x509', '-req', '-in', p(`${name}.csr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(serial++),
      '-days', '50', '-sha256', '-extfile', p('ext.cnf'), '-extensions', sec, '-out', p(`${name}.pem`)])
  const selfSignedCa = (name: string, cn: string) =>
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', `/CN=${cn}`, '-addext', CA[0], '-addext', CA[1],
      '-keyout', p(`${name}.key`), '-out', p(`${name}.pem`)])
  const cell = async (name: string, key: string, blocks: string[]) => {
    await fs.writeFile(p(`${name}.cell.pem`), Buffer.concat(await Promise.all(blocks.map((b) => fs.readFile(p(`${b}.pem`))))))
    await fs.copyFile(p(`${key}.key`), p(`${name}.cell.key`))
  }
  /** What a verify-full client that holds only the private root decides about the served blocks. */
  const rootOnlyClient = (name: string, leaf: string) =>
    spawnSync('openssl', ['verify', '-purpose', 'sslserver', '-verify_hostname', HOST, '-auth_level', '2',
      '-CAfile', p('root.pem'), '-untrusted', p(`${name}.cell.pem`), p(`${leaf}.pem`)], { encoding: 'utf8' }).status === 0
  const check = (name: string) => readOperatorTls(p(`${name}.cell.pem`), p(`${name}.cell.key`), HOST, p('copies'))

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'h-rv11b-'))
    await fs.writeFile(p('ext.cnf'), EXT)
    selfSignedCa('root', 'rv11b-root')
    selfSignedCa('stale', 'rv11b-root') // the root's name, another key (a re-keyed or stale root)
    request('int1', '/CN=rv11b-int1'); sign('int1', 'root', 'ca')
    request('int2', '/CN=rv11b-int2'); sign('int2', 'int1', 'ca')
    request('leaf', `/CN=${HOST}`); sign('leaf', 'int2', 'leaf')
    request('intn', '/CN=rv11b-intn'); sign('intn', 'root', 'canokid')
    request('leafn', `/CN=${HOST}`); sign('leafn', 'intn', 'leafnokid')
    await cell('full', 'leaf', ['leaf', 'int2', 'int1'])
    await cell('stale-root', 'leaf', ['leaf', 'int2', 'int1', 'stale'])
    await cell('stale-root-no-key-ids', 'leafn', ['leafn', 'intn', 'stale'])
  }, 120_000)
  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  it('control: the chain with the root left out is accepted by the client and by the check', async () => {
    expect(rootOnlyClient('full', 'leaf')).toBe(true)
    await expect(check('full')).resolves.toBeTruthy()
  })

  it.each([
    ['stale-root', 'leaf'],
    ['stale-root-no-key-ids', 'leafn'],
  ])('B: %s (a self-signed block with the root\'s name and another key ends the file) is accepted like the client does', async (name, leaf) => {
    expect(rootOnlyClient(name, leaf)).toBe(true)
    await expect(check(name)).resolves.toBeTruthy()
  })

  describe('C: openssl gives no verdict', () => {
    let shim: string
    let oldPath: string | undefined
    beforeEach(async () => {
      shim = await fs.mkdtemp(path.join(root, 'shim-'))
      oldPath = process.env.PATH
      process.env.PATH = `${shim}:${oldPath}`
    })
    afterEach(() => {
      process.env.PATH = oldPath
    })

    it('an openssl that does not know an option is reported as "could not be checked", not as a bad chain', async () => {
      await fs.writeFile(path.join(shim, 'openssl'), '#!/bin/sh\necho "verify: Unknown option: -auth_level" >&2\nexit 1\n', { mode: 0o755 })
      const error = await check('full').then(() => null, (e: unknown) => e as Error)
      expect(error).not.toBeNull()
      expect(error!.message).toContain(p('full.cell.pem'))
      expect(error!.message).not.toMatch(/does not verify|serve the full chain/)
      expect(error!.message).toMatch(/could not be checked/)
    })

    it('an openssl that is killed by the time limit is reported as "could not be checked", not as a bad chain', async () => {
      await fs.writeFile(path.join(shim, 'openssl'), '#!/bin/sh\nexec sleep 40\n', { mode: 0o755 })
      const error = await check('full').then(() => null, (e: unknown) => e as Error)
      expect(error).not.toBeNull()
      expect(error!.message).not.toMatch(/does not verify|serve the full chain/)
      expect(error!.message).toMatch(/could not be checked/)
    }, 40_000)
  })
})
