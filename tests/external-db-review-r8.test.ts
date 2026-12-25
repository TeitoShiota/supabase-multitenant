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
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { loadExternalDbConfig } from '../src/lib/external-db'
import { MetadataModel } from './helpers/pooler-metadata'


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
          return ok(input.startsWith('select has_database_privilege') ? 't\n' : 'GRANT')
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

/**
 * Reviewer attack cases, round 8 (#164). The fake is copied from round 7.
 *
 * Class (still T): "the pre-replace TLS check accepts a pair the replaced pooler cannot serve to the
 * clients the card names (psql with sslmode=verify-full, the Supabase CLI for db push)". Round 7 put
 * the signature algorithm, PEM shape, host, validity and pair on an allow-list. The other properties
 * of the set are still accept-unless-Node-objects. Measured live on supavisor 2.10.6 (h-rev8
 * live8.log, live8b.log, live8c.log): each pair below REPLACED a working pooler, then
 * - a certificate with no SAN, host only in the CN (docs: "the CN alone does not count"): accepted;
 * - a partial wildcard SAN (d*.example.test): libpq verify-full "does not match host name";
 * - EKU clientAuth only, an unknown critical extension, keyUsage keyCertSign only: verify-full fails;
 * - a secp256k1 key (ecdsa-with-SHA256, on the allow-list): EVERY handshake fails, psql and CLI
 *   ("tlsv1 alert insufficient security"), the same shape as SHA-1 in round 7;
 * - brainpoolP256r1, P-521, Ed25519 and Ed448 keys (EdDSA is on the allow-list): psql works, the real
 *   supabase CLI 2.122.1 fails every connection (TLSV1_ALERT_INSUFFICIENT_SECURITY), so db push,
 *   the card goal, is broken while the pooler reports healthy;
 * - an RSA-1024 key: libpq verify-full fails (OpenSSL security level);
 * - a chain whose second CERTIFICATE block is not a certificate: every handshake fails (bad_record_mac).
 * Controls that both clients accepted live: RSA 2048 and 4096, P-256, P-384.
 * Fixes may extend the fake; they must not weaken an assertion.
 */
describe('external database access: the certificate allow-list covers every property clients check (#164, reviewer round 8)', () => {
  let root: string
  let host: FakeHost
  let tls: string
  const deps = (env: Record<string, string>): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir: path.join(root, 'pooler') })
  const envFor = (cert: string, key: string) => ({ ...ON, EXTERNAL_DB_TLS_CERT_PATH: cert, EXTERNAL_DB_TLS_KEY_PATH: key })
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr)
  }
  /** A self-signed pair; 'key' picks the key type, 'ext' adds -addext values, 'san' null drops the SAN. */
  const gen = (name: string, o: { key?: string[]; ext?: string[]; san?: string | null; cn?: string } = {}) => {
    const san = o.san === undefined ? 'DNS:db.example.test' : o.san
    ossl([
      'req', '-x509', ...(o.key ?? ['-newkey', 'rsa:2048']), '-nodes', '-days', '30', '-subj', '/CN=' + (o.cn ?? 'db.example.test'),
      ...(san === null ? [] : ['-addext', 'subjectAltName=' + san]),
      ...(o.ext ?? []).flatMap((e) => ['-addext', e]),
      '-keyout', path.join(tls, name + '.key'), '-out', path.join(tls, name + '.crt'),
    ])
    return [path.join(tls, name + '.crt'), path.join(tls, name + '.key')] as const
  }
  const ec = (curve: string) => ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:' + curve]
  const poolerMutations = (since: number) =>
    host.calls.slice(since).filter((c) => c.command === 'docker' && ['run', 'rm', 'create', 'restart', 'stop', 'rename'].includes(c.args[0]) &&
      c.args.join(' ').includes(POOLER_CONTAINER) && !c.args.join(' ').includes(POOLER_DB_CONTAINER))

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r8-'))
    tls = path.join(root, 'tls')
    await fs.mkdir(tls)
    host = new FakeHost()
    gen('good')
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  const refused: Array<[string, () => readonly [string, string] | Promise<readonly [string, string]>]> = [
    ['a certificate with no SAN, host only in the CN', () => gen('cnonly', { san: null })],
    ['a partial wildcard SAN (d*.example.test)', () => gen('partial', { cn: 'd*.example.test', san: 'DNS:d*.example.test' })],
    ['an EKU without serverAuth (clientAuth only)', () => gen('eku', { ext: ['extendedKeyUsage=clientAuth'] })],
    ['an unknown critical extension', () => gen('crit', { ext: ['1.2.3.4.5.6.7=critical,DER:05:00'] })],
    ['a keyUsage without digitalSignature (keyCertSign only)', () => gen('ku', { ext: ['keyUsage=critical,keyCertSign'] })],
    ['a secp256k1 key (every handshake fails)', () => gen('k1', { key: ec('secp256k1') })],
    ['a brainpoolP256r1 key (the supabase CLI refuses it)', () => gen('bp', { key: ec('brainpoolP256r1') })],
    ['a P-521 key (the supabase CLI refuses it)', () => gen('p521', { key: ec('P-521') })],
    ['an Ed25519 key (the supabase CLI refuses it)', () => gen('ed25519', { key: ['-newkey', 'ed25519'] })],
    ['an Ed448 key (the supabase CLI refuses it)', () => gen('ed448', { key: ['-newkey', 'ed448'] })],
    ['an RSA-1024 key (libpq verify-full refuses it)', () => gen('r1024', { key: ['-newkey', 'rsa:1024'] })],
    ['a chain whose second CERTIFICATE block is not a certificate', async () => {
      const [cert, key] = gen('chainjunk')
      await fs.appendFile(cert, '-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n')
      return [cert, key] as const
    }],
  ]

  it.each(refused)('%s is refused before the working pooler is touched', async (_label, make) => {
    const good = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    const before = host.containers.get(POOLER_CONTAINER)!.args.join(' ')
    const since = host.calls.length
    const [cert, key] = await make()
    const env = envFor(cert, key)
    await expect(ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))).rejects.toThrow(cert)
    expect(poolerMutations(since)).toEqual([])
    expect(host.containers.get(POOLER_CONTAINER)!.args.join(' ')).toBe(before)
  })

  const accepted: Array<[string, () => readonly [string, string]]> = [
    ['RSA 4096', () => gen('r4096', { key: ['-newkey', 'rsa:4096'] })],
    ['P-256', () => gen('p256', { key: ec('P-256') })],
    ['P-384', () => gen('p384', { key: ec('P-384') })],
    ['a full-label wildcard (*.example.test)', () => gen('wild', { cn: '*.example.test', san: 'DNS:*.example.test' })],
    ['keyUsage digitalSignature,keyEncipherment + EKU serverAuth', () =>
      gen('leaf', { ext: ['keyUsage=critical,digitalSignature,keyEncipherment', 'extendedKeyUsage=serverAuth'] })],
    ['a chain of two valid certificates, leaf first', () => {
      const [cert, key] = gen('chain')
      gen('other', { cn: 'ca.example', san: 'DNS:ca.example' })
      spawnSync('sh', ['-c', 'cat "$1" >> "$2"', 'sh', path.join(tls, 'other.crt'), cert])
      return [cert, key] as const
    }],
  ]

  it.each(accepted)('control: %s is accepted and replaces the pooler', async (_label, make) => {
    const good = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    const before = host.containers.get(POOLER_CONTAINER)!.args.join(' ')
    const [cert, key] = make()
    const env = envFor(cert, key)
    await ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))
    expect(host.containers.get(POOLER_CONTAINER)!.running).toBe(true)
    expect(host.containers.get(POOLER_CONTAINER)!.args.join(' ')).not.toBe(before)
  })
})
