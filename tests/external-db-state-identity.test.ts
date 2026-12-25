import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  ensureSharedPooler,
  readOperatorTls,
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
    /** What the pooler really gets: the bytes of the files mounted at the two TLS destinations. */
    const mountedBytes = async () => {
      const args = host.containers.get(POOLER_CONTAINER)!.args
      const src = (dest: string) => args.find((a) => a.endsWith(`:${dest}:ro`))!.split(':')[0]
      return { cert: await fs.readFile(src('/etc/pooler-tls/cert.pem')), key: await fs.readFile(src('/etc/pooler-tls/key.pem')) }
    }

    beforeEach(async () => {
      tls = await fs.realpath(await fs.mkdtemp(path.join(root, 'tls-')))
    })

    it('a link leaf is checked as its resolved file and mounted as a panel-owned copy of those bytes', async () => {
      const a = makeTlsPair(tls, 'a')
      const b = makeTlsPair(tls, 'b')
      await fs.symlink(a.cert, path.join(tls, 'live.crt'))
      await fs.symlink(a.key, path.join(tls, 'live.key'))
      await ensure(path.join(tls, 'live.crt'), path.join(tls, 'live.key'))
      expect((await mountedBytes()).cert).toEqual(await fs.readFile(a.cert))
      expect((await mountedBytes()).key).toEqual(await fs.readFile(a.key))
      // renewal by flipping both links to the new pair: the pooler is replaced by the new pair
      await fs.rm(path.join(tls, 'live.crt'))
      await fs.rm(path.join(tls, 'live.key'))
      await fs.symlink(b.cert, path.join(tls, 'live.crt'))
      await fs.symlink(b.key, path.join(tls, 'live.key'))
      const r = await ensure(path.join(tls, 'live.crt'), path.join(tls, 'live.key'))
      expect(r.recreated).toBe(true)
      expect((await mountedBytes()).cert).toEqual(await fs.readFile(b.cert))
    })

    it('an intermediate directory link and a link to a link are resolved the same way', async () => {
      const a = makeTlsPair(tls, 'a')
      await fs.symlink(tls, path.join(root, 'dirlink'))
      await fs.symlink(a.cert, path.join(tls, 'hop1.crt'))
      await fs.symlink(path.join(tls, 'hop1.crt'), path.join(tls, 'hop2.crt'))
      await ensure(path.join(root, 'dirlink', 'hop2.crt'), path.join(root, 'dirlink', 'a.key'))
      expect((await mountedBytes()).cert).toEqual(await fs.readFile(a.cert))
      expect((await mountedBytes()).key).toEqual(await fs.readFile(a.key))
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

/**
 * Card H (#164), round 7 finding T, builder side. Class: "the check before the working pooler is
 * replaced is a deny-list". It is now an allow-list (PEM text, unencrypted key that belongs to the
 * certificate, SHA-2/EdDSA signature, valid for EXTERNAL_DB_HOST, inside its validity period), the
 * checked bytes are what is mounted (panel-owned copies), and the old pooler stays until the new one
 * is healthy. The reviewer's tests (external-db-review-r7) pin the outcomes; these list the sets.
 */
describe('external database access: allow-listed operator certificate (#164, round 7 finding T)', () => {
  let root: string
  let dir: string
  let tls: string
  let host: Host
  const deps = (env: Record<string, string>, over: Partial<PoolerDeps> = {}): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir, ...over })
  const envFor = (cert: string, key: string) => ({ ...ON, EXTERNAL_DB_TLS_CERT_PATH: cert, EXTERNAL_DB_TLS_KEY_PATH: key })
  const ensure = (cert: string, key: string, over: Partial<PoolerDeps> = {}) => {
    const env = envFor(cert, key)
    return ensureSharedPooler(loadExternalDbConfig(env)!, deps(env, over))
  }
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr)
  }
  /** One generated pair; `extra` goes to `openssl req`, `keyArgs` picks the key type. */
  const gen = (name: string, o: { cn?: string; san?: string; extra?: string[]; key?: string[] } = {}) => {
    ossl([
      'req', '-x509', '-nodes', '-days', '30', '-subj', `/CN=${o.cn ?? 'db.example.test'}`,
      '-addext', `subjectAltName=${o.san ?? 'DNS:db.example.test'}`,
      ...(o.key ?? ['-newkey', 'rsa:2048']),
      '-keyout', path.join(tls, `${name}.key`), '-out', path.join(tls, `${name}.crt`), ...(o.extra ?? []),
    ])
    return { cert: path.join(tls, `${name}.crt`), key: path.join(tls, `${name}.key`) }
  }
  const poolerState = () => {
    const c = host.containers.get(POOLER_CONTAINER)
    return c ? { running: c.running, config: c.labels['smbt.config'] } : null
  }

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-t-'))
    dir = path.join(root, 'pooler')
    tls = path.join(root, 'tls')
    await fs.mkdir(tls)
    host = new Host()
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  describe('the check: every shape on the allow-list passes, everything else is refused with the path named', () => {
    const accepted: Array<[string, () => { cert: string; key: string } | Promise<{ cert: string; key: string }>]> = [
      ['RSA 2048, SHA-256', () => gen('a')],
      ['RSA, SHA-384', () => gen('sha384', { extra: ['-sha384'] })],
      ['RSA, SHA-512', () => gen('sha512', { extra: ['-sha512'] })],
      ['EC P-256', () => gen('p256', { key: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'] })],
      ['EC P-384', () => gen('p384', { key: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384'] })],
      ['a wildcard for the host', () => gen('wild', { cn: '*.example.test', san: 'DNS:*.example.test' })],
      ['text before the marker (openssl "Bag Attributes")', async () => {
        const p = gen('bag')
        await fs.writeFile(p.cert, `Bag Attributes\n    friendlyName: x\nsubject=/CN=db.example.test\n${await fs.readFile(p.cert, 'utf8')}`)
        return p
      }],
      ['CRLF line ends', async () => {
        const p = gen('crlf')
        await fs.writeFile(p.cert, (await fs.readFile(p.cert, 'utf8')).replace(/\n/g, '\r\n'))
        return p
      }],
      ['trailing text after the certificate', async () => {
        const p = gen('trail')
        await fs.appendFile(p.cert, '\nnotes\n')
        return p
      }],
    ]
    it.each(accepted)('accepts %s', async (_n, make) => {
      const p = await make()
      const r = await readOperatorTls(p.cert, p.key, 'db.example.test', dir)
      expect(r.cert.startsWith(`${dir}${path.sep}`)).toBe(true)
      expect(r.key.startsWith(`${dir}${path.sep}`)).toBe(true)
    })

    it('accepts an IP certificate for an IP host, and refuses a DNS-only certificate for an IP host', async () => {
      const ip = gen('ip', { cn: '203.0.113.7', san: 'IP:203.0.113.7' })
      await expect(readOperatorTls(ip.cert, ip.key, '203.0.113.7', dir)).resolves.toBeTruthy()
      const dns = gen('dns')
      await expect(readOperatorTls(dns.cert, dns.key, '203.0.113.7', dir)).rejects.toThrow(dns.cert)
    })

    it('accepts a chain whose leaf comes first', async () => {
      const leaf = gen('leaf')
      const other = gen('other', { cn: 'ca.example', san: 'DNS:ca.example' })
      await fs.writeFile(leaf.cert, Buffer.concat([await fs.readFile(leaf.cert), await fs.readFile(other.cert)]))
      await expect(readOperatorTls(leaf.cert, leaf.key, 'db.example.test', dir)).resolves.toBeTruthy()
    })

    const refused: Array<[string, () => { cert: string; key: string } | Promise<{ cert: string; key: string }>]> = [
      ['an RSA 1024 key (libpq verify-full refuses it)', () => gen('rsa1024', { key: ['-newkey', 'rsa:1024'] })],
      ['an Ed25519 key or signature (the supabase CLI refuses it)', () => gen('ed', { key: ['-newkey', 'ed25519'] })],
      ['a DER certificate', async () => {
        const p = gen('der')
        ossl(['x509', '-in', p.cert, '-outform', 'DER', '-out', `${p.cert}.der`])
        return { cert: `${p.cert}.der`, key: p.key }
      }],
      ['a certificate with a byte order mark', async () => {
        const p = gen('bom')
        await fs.writeFile(p.cert, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), await fs.readFile(p.cert)]))
        return p
      }],
      ['a certificate with binary bytes before the marker', async () => {
        const p = gen('bin')
        await fs.writeFile(p.cert, Buffer.concat([Buffer.from([0x00, 0x01, 0xff]), await fs.readFile(p.cert)]))
        return p
      }],
      ['a UTF-16 certificate', async () => {
        const p = gen('u16')
        await fs.writeFile(p.cert, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(await fs.readFile(p.cert, 'utf8'), 'utf16le')]))
        return p
      }],
      ['an empty certificate file', async () => {
        const p = gen('empty')
        await fs.writeFile(p.cert, '')
        return p
      }],
      ['a key with a byte order mark', async () => {
        const p = gen('kbom')
        await fs.writeFile(p.key, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), await fs.readFile(p.key)]))
        return p
      }],
      ['a DER key', async () => {
        const p = gen('kder')
        ossl(['pkey', '-in', p.key, '-outform', 'DER', '-out', `${p.key}.der`])
        return { cert: p.cert, key: `${p.key}.der` }
      }],
      ['an encrypted key', async () => {
        const p = gen('enc')
        ossl(['pkey', '-in', p.key, '-aes256', '-passout', 'pass:x', '-out', `${p.key}.enc`])
        return { cert: p.cert, key: `${p.key}.enc` }
      }],
      ['a key of another certificate', async () => {
        const a = gen('ka')
        const b = gen('kb')
        return { cert: a.cert, key: b.key }
      }],
      ['a SHA-1 signature', () => gen('sha1', { extra: ['-sha1'] })],
      ['a certificate for another host', () => gen('foreign', { cn: 'other.example', san: 'DNS:other.example' })],
      ['a wildcard that covers another level only', () => gen('deep', { cn: '*.example.test', san: 'DNS:*.deep.example.test' })],
      ['a certificate with the host only in the CN', () => gen('cnonly', { cn: 'db.example.test', san: 'DNS:other.example' })],
      ['an expired certificate', () => gen('exp', { extra: ['-not_before', '20230101000000Z', '-not_after', '20240201000000Z'] })],
      ['a certificate that is not valid yet', () => gen('fut', { extra: ['-not_before', '20380101000000Z', '-not_after', '20390101000000Z'] })],
    ]
    it.each(refused)('refuses %s, names the path and never echoes content', async (_n, make) => {
      const p = await make()
      const err = (await readOperatorTls(p.cert, p.key, 'db.example.test', dir).catch((e: Error) => e)) as Error
      expect(err).toBeInstanceOf(Error)
      expect(err.message.includes(p.cert) || err.message.includes(p.key)).toBe(true)
      expect(err.message).not.toContain('BEGIN')
      expect(err.message).not.toContain('PRIVATE')
    })

    it('the validity period is judged at the time of the call (boundary cells)', async () => {
      const p = gen('bound')
      const ok = await readOperatorTls(p.cert, p.key, 'db.example.test', dir)
      expect(ok).toBeTruthy()
      const later = new Date(Date.now() + 40 * 24 * 3600 * 1000)
      await expect(readOperatorTls(p.cert, p.key, 'db.example.test', dir, later)).rejects.toThrow(/validity period/)
      const earlier = new Date(Date.now() - 24 * 3600 * 1000)
      await expect(readOperatorTls(p.cert, p.key, 'db.example.test', dir, earlier)).rejects.toThrow(/validity period/)
    })
  })

  describe('mounted bytes are the checked bytes', () => {
    it('the pooler mounts panel-owned copies (key 0600, directory 0700) and a later change of the operator file is not seen', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      const args = host.containers.get(POOLER_CONTAINER)!.args
      const src = (dest: string) => args.find((x) => x.endsWith(`:${dest}:ro`))!.split(':')[0]
      const certSrc = src('/etc/pooler-tls/cert.pem')
      const keySrc = src('/etc/pooler-tls/key.pem')
      expect(path.dirname(certSrc).startsWith(dir)).toBe(true)
      expect((await fs.stat(keySrc)).mode & 0o777).toBe(0o600)
      expect((await fs.stat(path.dirname(keySrc))).mode & 0o777).toBe(0o700)
      const before = await fs.readFile(certSrc)
      await fs.writeFile(a.cert, 'garbage after the check')
      expect(await fs.readFile(certSrc)).toEqual(before)
    })

    it('a renewal gets a new copy and the pooler is replaced; the old copies go once the new pooler is healthy', async () => {
      const a = gen('a')
      const b = gen('b')
      await ensure(a.cert, a.key)
      const copies = async () => (await fs.readdir(path.join(dir, 'tls-operator'))).sort()
      expect(await copies()).toHaveLength(2)
      const r = await ensure(b.cert, b.key)
      expect(r.recreated).toBe(true)
      expect(await copies()).toHaveLength(2)
      expect((await ensure(b.cert, b.key)).recreated).toBe(false)
    })

    it('an unchanged pair is not copied again and replaces nothing', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      const runs = host.poolerRuns().length
      const r = await ensure(a.cert, a.key)
      expect(r.recreated).toBe(false)
      expect(host.poolerRuns().length).toBe(runs)
    })

    it('a data directory that docker cannot mount (":" in the path) is refused before anything is replaced', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      const before = poolerState()
      const b = gen('b')
      const colon = path.join(root, 'a:b')
      const env = envFor(b.cert, b.key)
      await expect(ensureSharedPooler(loadExternalDbConfig(env)!, deps(env, { dir: colon }))).rejects.toThrow(/cannot be mounted/)
      expect(poolerState()).toEqual(before)
    })
  })

  describe('the working pooler stays until the new one is healthy', () => {
    it.each([
      ['docker run fails (port taken)', (c: string, a: string[]) => c === 'docker' && a[0] === 'run' && a.includes(POOLER_CONTAINER)],
      ['the new pooler never becomes healthy', (c: string, a: string[]) => c === 'docker' && a[0] === 'inspect' && a.includes('{{.State.Health.Status}}')],
    ])('%s -> the old pooler is back under its name, running, with its old config', async (_n, when) => {
      const a = gen('a')
      const b = gen('b')
      await ensure(a.cert, a.key)
      const before = poolerState()
      host.failWhen = when
      await expect(ensure(b.cert, b.key)).rejects.toThrow()
      host.failWhen = () => false
      expect(poolerState()).toEqual(before)
      expect(host.containers.has('smbt-shared-pooler-previous')).toBe(false)
      // a rerun with the same new pair then succeeds
      const r = await ensure(b.cert, b.key)
      expect(r.recreated).toBe(true)
      expect(host.containers.has('smbt-shared-pooler-previous')).toBe(false)
    })

    it('a rename that fails starts the old pooler again and fails the call', async () => {
      const a = gen('a')
      const b = gen('b')
      await ensure(a.cert, a.key)
      const before = poolerState()
      host.failWhen = (c, args) => c === 'docker' && args[0] === 'rename'
      await expect(ensure(b.cert, b.key)).rejects.toThrow(/rename/)
      host.failWhen = () => false
      expect(poolerState()).toEqual(before)
    })

    it('a crash after the rename (only the "previous" container exists) is repaired by the next call', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      const c = host.containers.get(POOLER_CONTAINER)!
      host.containers.delete(POOLER_CONTAINER)
      c.running = false
      host.containers.set('smbt-shared-pooler-previous', c)
      const r = await ensure(a.cert, a.key)
      expect(host.containers.has('smbt-shared-pooler-previous')).toBe(false)
      expect(poolerState()?.running).toBe(true)
      expect(r.recreated).toBe(false)
    })

    it('a leftover "previous" next to a working pooler is dropped', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      host.containers.set('smbt-shared-pooler-previous', { ...host.containers.get(POOLER_CONTAINER)! })
      await ensure(a.cert, a.key)
      expect(host.containers.has('smbt-shared-pooler-previous')).toBe(false)
      expect(poolerState()?.running).toBe(true)
    })

    it('a "previous" container this panel did not label is never touched', async () => {
      const a = gen('a')
      await ensure(a.cert, a.key)
      host.containers.set('smbt-shared-pooler-previous', { running: true, labels: {}, args: [] })
      await ensure(a.cert, a.key)
      expect(host.containers.has('smbt-shared-pooler-previous')).toBe(true)
    })
  })
})
