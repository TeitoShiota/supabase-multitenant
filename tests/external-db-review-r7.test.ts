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

/**
 * Reviewer attack cases, round 7 (#164). The fake below is copied from round 6 (see its notes).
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

/**
 * Reviewer attack cases, round 7 (#164). Class: "the pre-replace check passes, yet the pooler that
 * replaces the working one cannot serve verifiable TLS". Measured live on supavisor 2.10.6
 * (h-rev7 live7.log, live7c.log, live7d.log):
 * - a DER certificate or a PEM certificate with a UTF-8 BOM passes Node's X509Certificate, the
 *   working pooler is removed, the new one crash-loops (`{:options, {:certfile, ...}}`), 95 s later
 *   the panel blames the metadata volume;
 * - a SHA-1 signed certificate: pooler replaced, healthy, every handshake fails (handshake_failure);
 * - a certificate for another host or outside its validity period: replaced and served, so every
 *   `sslmode=verify-full` client (the mode the Connect dialog recommends) is refused;
 * - the host mounts the operator path, the panel checked its own view of it: with the cert/key
 *   file-bound into the panel (what the refusal message asks for), a certbot renewal is never picked
 *   up, and a pooler recreated during a renewal serves a cert with another cert's key while the panel
 *   validated a consistent pair (psql: `SSL error: last octet invalid`, server: bad_record_mac);
 * - the old pooler is removed before the new `docker run` can fail (port taken, invalid -v spec from
 *   a resolved path with ':'), leaving no pooler at all.
 * Fixes may extend the fake; they must not weaken an assertion.
 */
describe('external database access: a replaced pooler must be able to serve verifiable TLS (#164, reviewer round 7)', () => {
  let root: string
  let host: FakeHost
  let tls: string
  const deps = (env: Record<string, string>): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env, dir: path.join(root, 'pooler') })
  const envFor = (cert: string, key: string, extra: Record<string, string> = {}) => ({ ...ON, EXTERNAL_DB_TLS_CERT_PATH: cert, EXTERNAL_DB_TLS_KEY_PATH: key, ...extra })
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr)
  }
  const gen = (name: string, extra: string[] = [], subj = '/CN=db.example.test', san = 'DNS:db.example.test') =>
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', subj, '-addext', `subjectAltName=${san}`,
      '-keyout', path.join(tls, `${name}.key`), '-out', path.join(tls, `${name}.crt`), ...extra])
  const poolerMutations = (since: number) =>
    host.calls.slice(since).filter((c) => c.command === 'docker' && ['run', 'rm', 'create', 'restart', 'stop'].includes(c.args[0]) &&
      c.args.join(' ').includes(POOLER_CONTAINER) && !c.args.join(' ').includes(POOLER_DB_CONTAINER))
  const tlsMountSources = () => {
    const args = host.containers.get(POOLER_CONTAINER)!.args
    return args.flatMap((a, i) => (args[i - 1] === '-v' && a.includes(':/etc/pooler-tls/') ? [a.split(':')[0]] : []))
  }

  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-r7-'))
    tls = path.join(root, 'tls')
    await fs.mkdir(tls)
    host = new FakeHost()
    gen('good')
    gen('renewed')
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(root, { recursive: true, force: true })
  })

  it('positive control: a renewed PEM pair for the host, inside its validity period, replaces the pooler', async () => {
    const good = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    const env = envFor(path.join(tls, 'renewed.crt'), path.join(tls, 'renewed.key'))
    const r = await ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))
    expect(r.recreated).toBe(true)
  })

  const refused: Array<[string, () => Promise<[string, string]>]> = [
    ['a DER-encoded certificate (live: crash loop)', async () => {
      ossl(['x509', '-in', path.join(tls, 'good.crt'), '-outform', 'DER', '-out', path.join(tls, 'good.der')])
      return [path.join(tls, 'good.der'), path.join(tls, 'good.key')]
    }],
    ['a PEM certificate with a UTF-8 byte order mark (live: crash loop)', async () => {
      const pem = await fs.readFile(path.join(tls, 'good.crt'))
      await fs.writeFile(path.join(tls, 'bom.crt'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), pem]))
      return [path.join(tls, 'bom.crt'), path.join(tls, 'good.key')]
    }],
    ['a SHA-1 signed certificate (live: every handshake fails)', async () => {
      gen('sha1', ['-sha1'])
      return [path.join(tls, 'sha1.crt'), path.join(tls, 'sha1.key')]
    }],
    ['a certificate for another host (verify-full clients refused)', async () => {
      gen('other', [], '/CN=other.example', 'DNS:other.example')
      return [path.join(tls, 'other.crt'), path.join(tls, 'other.key')]
    }],
    ['an expired certificate (verify-full clients refused)', async () => {
      gen('expired', ['-not_before', '20230101000000Z', '-not_after', '20240201000000Z'])
      return [path.join(tls, 'expired.crt'), path.join(tls, 'expired.key')]
    }],
    ['a certificate that is not valid yet (verify-full clients refused)', async () => {
      gen('future', ['-not_before', '20300101000000Z', '-not_after', '20310101000000Z'])
      return [path.join(tls, 'future.crt'), path.join(tls, 'future.key')]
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

  it('the bytes the pooler mounts are the bytes that were checked, even when the operator path changes afterwards', async () => {
    // certbot layout: live/<leaf> -> ../archive/<n>; the host daemon resolves the leaf on ITS fs, which
    // can differ from the panel's view (file binds pin the panel's inode). Whatever the mechanism, the
    // file handed to docker must keep the checked content.
    await fs.mkdir(path.join(tls, 'live'))
    await fs.symlink('../good.crt', path.join(tls, 'live', 'cert.pem'))
    await fs.symlink('../good.key', path.join(tls, 'live', 'key.pem'))
    const env = envFor(path.join(tls, 'live', 'cert.pem'), path.join(tls, 'live', 'key.pem'))
    await ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))
    const checkedCert = await fs.readFile(path.join(tls, 'good.crt'))
    const checkedKey = await fs.readFile(path.join(tls, 'good.key'))
    // renewal flips the links, and the old archive files are rewritten in place (not something the panel
    // may rely on staying put)
    await fs.rm(path.join(tls, 'live', 'cert.pem'))
    await fs.rm(path.join(tls, 'live', 'key.pem'))
    await fs.symlink('../renewed.crt', path.join(tls, 'live', 'cert.pem'))
    await fs.symlink('../good.key', path.join(tls, 'live', 'key.pem'))
    await fs.writeFile(path.join(tls, 'good.crt'), await fs.readFile(path.join(tls, 'renewed.crt')))
    const [certSrc, keySrc] = tlsMountSources()
    expect(certSrc && keySrc).toBeTruthy()
    // the mounted sources are panel-owned (under the pooler's own directory, which the panel already
    // requires at the same path on the host), not the operator's path that the host resolves itself
    expect(path.relative(path.join(root, 'pooler'), certSrc).split(path.sep)[0]).not.toBe('..')
    expect(path.relative(path.join(root, 'pooler'), keySrc).split(path.sep)[0]).not.toBe('..')
    expect(await fs.readFile(certSrc)).toEqual(checkedCert)
    expect(await fs.readFile(keySrc)).toEqual(checkedKey)
  })

  it('a resolved certificate path that docker cannot mount (":" in a link target) is refused before the working pooler is removed', async () => {
    const good = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    await fs.mkdir(path.join(tls, 'a:b'))
    await fs.copyFile(path.join(tls, 'renewed.crt'), path.join(tls, 'a:b', 'cert.pem'))
    await fs.copyFile(path.join(tls, 'renewed.key'), path.join(tls, 'a:b', 'key.pem'))
    await fs.symlink(path.join(tls, 'a:b', 'cert.pem'), path.join(tls, 'colon.crt'))
    await fs.symlink(path.join(tls, 'a:b', 'key.pem'), path.join(tls, 'colon.key'))
    const realRun = host.run
    host.run = async (command, args, options) => {
      // real docker: `invalid spec: ...: too many colons` for a -v source holding ':'
      if (command === 'docker' && args[0] === 'run' && args.some((a, i) => args[i - 1] === '-v' && a.split(':').length > 3)) {
        return { code: 125, stdout: '', stderr: 'docker: invalid spec: too many colons' }
      }
      return realRun(command, args, options)
    }
    const env = envFor(path.join(tls, 'colon.crt'), path.join(tls, 'colon.key'))
    await ensureSharedPooler(loadExternalDbConfig(env)!, deps(env)).catch(() => undefined)
    // either it was served from a panel-owned copy (recreated, running) or refused with the old pooler intact
    expect(host.containers.get(POOLER_CONTAINER)?.running).toBe(true)
  })

  it('a new pooler that fails to start (port already taken) leaves the working pooler serving', async () => {
    const good = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'))
    await ensureSharedPooler(loadExternalDbConfig(good)!, deps(good))
    const realRun = host.run
    host.run = async (command, args, options) => {
      if (command === 'docker' && args[0] === 'run' && args.includes(POOLER_CONTAINER) && args.join(' ').includes('16000')) {
        return { code: 125, stdout: '', stderr: 'Bind for 0.0.0.0:16000 failed: port is already allocated' }
      }
      return realRun(command, args, options)
    }
    const env = envFor(path.join(tls, 'good.crt'), path.join(tls, 'good.key'), { EXTERNAL_DB_SESSION_PORT: '16000' })
    await expect(ensureSharedPooler(loadExternalDbConfig(env)!, deps(env))).rejects.toThrow()
    expect(host.containers.get(POOLER_CONTAINER)?.running).toBe(true)
  })
})
