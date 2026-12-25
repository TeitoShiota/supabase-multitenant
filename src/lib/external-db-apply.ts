/**
 * External database access (#164, ADR-0004): the half that touches the machine.
 *
 * Owns one shared Supavisor (`smbt-shared-pooler`) plus a private metadata Postgres
 * (`smbt-shared-pooler-db`) on a private network, and one tiny TCP relay per project (`<slug>-xr`)
 * that is the ONLY thing sitting on both the private network and the project's own network. The
 * pooler itself never joins a project network, so nothing a tenant can reach exposes the pooler's
 * Erlang distribution port, its management API, its plaintext proxy ports or its routing table
 * (constitution I). Everything is opt-in through `EXTERNAL_DB_HOST` (see `external-db.ts`); with it
 * unset no function here runs a docker command, except that a sync removes what an earlier run
 * left behind.
 *
 * Failure policy (constitution II): nothing here throws into a project's deploy or delete. A tenant
 * that cannot be registered is reported and skipped, and `syncExternalDb` carries on with the next.
 */
import { X509Certificate, createHash, createHmac, createPrivateKey, randomBytes } from 'node:crypto'
import { promises as fs } from 'node:fs'
import path from 'node:path'

import { runWithStdin } from './exec-stdin'
import {
  ExternalDbConfigError,
  buildTenantRegistration,
  curlConfig,
  SLUG_RULE,
  isValidTenantSlug,
  loadExternalDbConfig,
  relayHost,
  signPoolerJwt,
  type ExternalDbConfig,
} from './external-db'
import { DEFAULT_DATA_DIR, ENV_DATA_PATH, getMode } from './paths'
import { databaseFromEnvLines, inspectEnvArgs } from './tenant-database'

export const POOLER_CONTAINER = 'smbt-shared-pooler'
/** The working pooler while its replacement starts; renamed back if the replacement fails. */
export const POOLER_PREVIOUS = 'smbt-shared-pooler-previous'
export const POOLER_DB_CONTAINER = 'smbt-shared-pooler-db'
export const POOLER_NETWORK = 'smbt-shared-pooler-net'
export const POOLER_DB_VOLUME = 'smbt-shared-pooler-pgdata'
/**
 * All three images are pinned by digest: a tag can be re-pushed, and the relay in particular sits on
 * every tenant network and sees the plaintext between the pooler and the database (constitution I).
 * Bump the tag and the digest together, after reading the new image's changes.
 */
export const POOLER_IMAGE =
  'supabase/supavisor:2.10.6@sha256:add87f574aa2d4b6de482c39b78c335496b6d6966ee1d678724dfa5856b1ad96'
export const POOLER_DB_IMAGE =
  'postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea'
/** One tiny TCP relay per project: the only thing that sits on both the pooler's and the project's network. */
export const RELAY_IMAGE =
  'alpine/socat:1.8.0.3@sha256:beb4a68d9e4fe6b0f21ea774a0fde6c31f580dde6368939ed70100c5385b015e'
/** The port every relay listens on (the pooler's view of a project's database). */
export const RELAY_PORT = 5432
export const MANAGED_LABEL = 'smbt.managed'
export const CONFIG_LABEL = 'smbt.config'
type Kind = 'pooler' | 'pooler-db' | 'relay'

export interface CommandResult {
  code: number
  stdout: string
  stderr: string
}
export type Runner = (
  command: string,
  args: string[],
  options?: { input?: string; timeoutMs?: number }
) => Promise<CommandResult>

export interface PoolerDeps {
  run: Runner
  sleep: (ms: number) => Promise<void>
  env: Record<string, string | undefined>
  /** Overrides the shared pooler directory (tests). */
  dir?: string
}

export const defaultDeps: PoolerDeps = {
  run: (command, args, options) =>
    runWithStdin(command, args, options?.input ?? '', { timeoutMs: options?.timeoutMs ?? 60_000 }),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  env: process.env,
}

/** Where the pooler's state lives: the same absolute path inside the panel and on the host. */
export function sharedPoolerDir(deps: Pick<PoolerDeps, 'env' | 'dir'> = defaultDeps): string {
  if (deps.dir) return deps.dir
  if (getMode() === 'production') {
    return path.join(deps.env[ENV_DATA_PATH] || DEFAULT_DATA_DIR, 'shared', 'pooler')
  }
  return path.join(process.cwd(), 'shared-pooler')
}

/* ------------------------------------------------------------------------------------------ */
/* Secrets                                                                                    */
/* ------------------------------------------------------------------------------------------ */

const SECRET_KEYS = ['SECRET_KEY_BASE', 'VAULT_ENC_KEY', 'API_JWT_SECRET', 'METRICS_JWT_SECRET', 'DATABASE_URL', 'POSTGRES_PASSWORD', 'RELEASE_COOKIE'] as const

function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const match = /^([A-Z_]+)=(.*)$/.exec(line)
    if (match) out[match[1]] = match[2]
  }
  return out
}

function generateSecretsFile(): string {
  const dbPassword = randomBytes(24).toString('hex')
  const jwtSecret = randomBytes(32).toString('hex')
  return (
    [
      `SECRET_KEY_BASE=${randomBytes(64).toString('hex')}`,
      // Supavisor wants exactly 32 bytes for AES-GCM.
      `VAULT_ENC_KEY=${randomBytes(16).toString('hex')}`,
      `API_JWT_SECRET=${jwtSecret}`,
      `METRICS_JWT_SECRET=${jwtSecret}`,
      `POSTGRES_PASSWORD=${dbPassword}`,
      // The image ships one Erlang cookie, identical in every copy of the public image. A node that
      // keeps it can be driven by anyone who can reach its distribution port.
      `RELEASE_COOKIE=${randomBytes(32).toString('hex')}`,
      `DATABASE_URL=ecto://supavisor:${dbPassword}@${POOLER_DB_CONTAINER}:5432/_supabase`,
    ].join('\n') + '\n'
  )
}

/**
 * Create `pooler.env` once and never rewrite it: `VAULT_ENC_KEY` encrypts every stored tenant
 * password, so a regenerated key would orphan them. The file appears atomically at mode 0600
 * (written under a private name, then hard-linked), so a crash or a second panel process never
 * sees a half-written or world-readable file. A file from before the Erlang cookie existed only
 * gains that one line.
 */
async function ensureSecrets(dir: string): Promise<{ secrets: Record<string, string>; created: boolean }> {
  const file = path.join(dir, 'pooler.env')
  let created = false
  const read = async () => {
    let parsed = parseEnvFile(await fs.readFile(file, 'utf8'))
    if (!parsed.RELEASE_COOKIE) {
      await fs.appendFile(file, `RELEASE_COOKIE=${randomBytes(32).toString('hex')}\n`)
      parsed = parseEnvFile(await fs.readFile(file, 'utf8'))
    }
    for (const key of SECRET_KEYS) {
      if (!parsed[key]) throw new ExternalDbConfigError(`${file} is missing ${key}; restore it or remove the shared pooler`)
    }
    // Two copies of one password that disagree mean a hand-edited or half-restored file: the pooler
    // would log in with one and the metadata database would be set to the other.
    const urlPassword = /^ecto:\/\/supavisor:([^@]*)@/.exec(parsed.DATABASE_URL)?.[1]
    if (urlPassword !== parsed.POSTGRES_PASSWORD) {
      throw new ExternalDbConfigError(`${file}: DATABASE_URL and POSTGRES_PASSWORD disagree; restore the file or remove the shared pooler`)
    }
    return parsed
  }
  try {
    return { secrets: await read(), created }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
  }
  const tmp = path.join(dir, `.pooler.env.${randomBytes(6).toString('hex')}`)
  await fs.writeFile(tmp, generateSecretsFile(), { flag: 'wx', mode: 0o600 })
  try {
    await fs.link(tmp, file)
    created = true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  } finally {
    await fs.unlink(tmp).catch(() => undefined)
  }
  return { secrets: await read(), created }
}

/* ------------------------------------------------------------------------------------------ */
/* TLS                                                                                        */
/* ------------------------------------------------------------------------------------------ */

async function ensureSelfSigned(dir: string, host: string, deps: PoolerDeps): Promise<{ cert: string; key: string }> {
  const tlsDir = path.join(dir, 'tls')
  await fs.mkdir(tlsDir, { recursive: true, mode: 0o700 })
  const cert = path.join(tlsDir, 'cert.pem')
  const key = path.join(tlsDir, 'key.pem')
  const marker = path.join(tlsDir, 'host')

  const current = await fs.readFile(marker, 'utf8').catch(() => '')
  const present = await Promise.all([fs.stat(cert), fs.stat(key)]).then(
    () => true,
    () => false
  )
  if (present && current === host) return { cert, key }

  // Generate beside the final names and rename, so a crash never leaves a cert without its key.
  const suffix = randomBytes(6).toString('hex')
  const newCert = `${cert}.${suffix}`
  const newKey = `${key}.${suffix}`
  const san = /^[0-9.]+$/.test(host) ? `IP:${host}` : `DNS:${host}`
  const result = await deps.run(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650',
      '-subj', `/CN=${host}`, '-addext', `subjectAltName=${san}`,
      '-keyout', newKey, '-out', newCert,
    ],
    { timeoutMs: 60_000 }
  )
  if (result.code !== 0) {
    await Promise.all([newCert, newKey].map((f) => fs.unlink(f).catch(() => undefined)))
    throw new Error(`Could not generate the self-signed certificate: ${result.stderr.slice(0, 200)}`)
  }
  await fs.chmod(newKey, 0o600)
  await fs.chmod(newCert, 0o644)
  await fs.rename(newKey, key)
  await fs.rename(newCert, cert)
  await fs.writeFile(marker, host, { mode: 0o600 })
  return { cert, key }
}

/* ------------------------------------------------------------------------------------------ */
/* Containers                                                                                 */
/* ------------------------------------------------------------------------------------------ */

/**
 * Every container here gets the same lockdown, because they all share a kernel with the host:
 * no packet forwarding between the networks they sit on (a multi-homed box with forwarding on is a
 * router) and no privilege gain.
 */
const NO_FORWARDING = ['--sysctl', 'net.ipv4.ip_forward=0', '--sysctl', 'net.ipv6.conf.all.forwarding=0']
const NO_NEW_PRIVILEGES = ['--security-opt', 'no-new-privileges']

interface Inspected {
  running: boolean
  /** Carries this panel's label for the expected kind of container. */
  managed: boolean
  config: string
}

async function inspect(name: string, kind: Kind, deps: PoolerDeps): Promise<Inspected | null> {
  const r = await deps.run('docker', [
    'inspect',
    '-f',
    `{{.State.Running}}|{{index .Config.Labels "${MANAGED_LABEL}"}}|{{index .Config.Labels "${CONFIG_LABEL}"}}`,
    name,
  ])
  if (r.code !== 0) return null
  const [running, managed, config] = r.stdout.trim().split('|')
  return { running: running === 'true', managed: managed === kind, config: config ?? '' }
}

async function mustDocker(deps: PoolerDeps, args: string[], what: string, timeoutMs = 120_000): Promise<CommandResult> {
  const r = await deps.run('docker', args, { timeoutMs })
  if (r.code !== 0) throw new Error(`${what} failed: ${r.stderr.trim().slice(0, 300)}`)
  return r
}

async function ensureImage(image: string, deps: PoolerDeps): Promise<void> {
  const have = await deps.run('docker', ['image', 'inspect', image])
  if (have.code !== 0) await mustDocker(deps, ['pull', image], `docker pull ${image}`, 900_000)
}

async function waitFor(check: () => Promise<boolean>, what: string, deps: PoolerDeps, attempts = 90): Promise<void> {
  for (let i = 0; i < attempts; i++) {
    if (await check()) return
    await deps.sleep(1000)
  }
  throw new Error(`${what} did not become ready`)
}

function fingerprintOf(parts: unknown): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 16)
}

/** Content hash of a file the pooler serves: a renewed certificate must change the fingerprint. */
async function contentHash(file: string): Promise<string> {
  try {
    return createHash('sha256').update(await fs.readFile(file)).digest('hex')
  } catch {
    throw new ExternalDbConfigError(
      `Cannot read ${file} from inside the panel: mount the certificate and key into the panel at the same absolute path`
    )
  }
}

interface OperatorTls {
  /** Panel-owned copies of the checked bytes: these, and only these, are mounted into the pooler. */
  cert: string
  key: string
  certHash: string
  keyHash: string
  /** The checked bytes, written to the copies by `storeOperatorTls` once nothing else can refuse. */
  certData: Buffer
  keyData: Buffer
}

/** Signature algorithms a TLS 1.2/1.3 client still accepts: SHA-2 with RSA or ECDSA, and EdDSA. */
const SAFE_SIGNATURE_OIDS = new Set([
  '1.2.840.113549.1.1.11', // sha256WithRSAEncryption
  '1.2.840.113549.1.1.12', // sha384WithRSAEncryption
  '1.2.840.113549.1.1.13', // sha512WithRSAEncryption
  '1.2.840.10045.4.3.2', // ecdsa-with-SHA256
  '1.2.840.10045.4.3.3', // ecdsa-with-SHA384
  '1.2.840.10045.4.3.4', // ecdsa-with-SHA512
  '1.3.101.112', // Ed25519
  '1.3.101.113', // Ed448
])

/** One DER element: its tag, where its content starts and where it ends. */
function derElement(buf: Buffer, pos: number): { tag: number; start: number; end: number } {
  if (pos + 2 > buf.length) throw new Error('truncated')
  const tag = buf[pos]
  let length = buf[pos + 1]
  let start = pos + 2
  if (length & 0x80) {
    const count = length & 0x7f
    if (count < 1 || count > 4 || start + count > buf.length) throw new Error('bad length')
    length = 0
    for (let i = 0; i < count; i++) length = length * 256 + buf[start + i]
    start += count
  }
  if (start + length > buf.length) throw new Error('truncated')
  return { tag, start, end: start + length }
}

/** The signature algorithm OID (dotted) of a DER certificate: Certificate = { tbs, algorithm, signature }. */
function signatureAlgorithmOid(der: Buffer): string {
  const outer = derElement(der, 0)
  const tbs = derElement(der, outer.start)
  const algorithm = derElement(der, tbs.end)
  const oid = derElement(der, algorithm.start)
  if (oid.tag !== 0x06 || oid.end === oid.start) throw new Error('no algorithm')
  const parts: number[] = []
  let value = 0
  for (let i = oid.start; i < oid.end; i++) {
    value = value * 128 + (der[i] & 0x7f)
    if (!(der[i] & 0x80)) {
      parts.push(value)
      value = 0
    }
  }
  const first = parts.shift() as number
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80]
  return [...head, ...parts].join('.')
}

/** Bytes that may stand before the first PEM marker: printable ASCII and white space, nothing else. */
function textBeforeMarker(data: Buffer, marker: string): boolean {
  const at = data.indexOf(marker, 0, 'latin1')
  if (at < 0) return false
  for (let i = 0; i < at; i++) {
    const b = data[i]
    if (!(b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e))) return false
  }
  return true
}

/**
 * Read and check the operator's certificate and key BEFORE anything is replaced. This is an
 * allow-list: the files are used only when every property below is known to work, anything else is
 * refused with the path named and the running pooler is left alone.
 *  - PEM text (no byte order mark, no DER, nothing binary before the first marker),
 *  - the key is unencrypted and belongs to the certificate,
 *  - a SHA-2 or EdDSA signature (a SHA-1 certificate fails every handshake),
 *  - the certificate is valid for EXTERNAL_DB_HOST (`sslmode=verify-full` is what the dialog shows),
 *  - it is inside its validity period now.
 * Each path is resolved once (links, intermediate directories, `..` are followed; a dangling link, a
 * loop or a directory is refused). The checked bytes are then what is mounted, from panel-owned
 * copies (`storeOperatorTls`): the Docker host resolves an operator path itself and could see another
 * file than the panel did (a renewal between two link flips, a bind that pins an old inode).
 */
export async function readOperatorTls(certPath: string, keyPath: string, host: string, dir: string, now = new Date()): Promise<OperatorTls> {
  const load = async (file: string, what: string) => {
    try {
      return await fs.readFile(await fs.realpath(file))
    } catch {
      throw new ExternalDbConfigError(
        `Cannot read the ${what} ${file} from inside the panel as a file: mount the certificate and key into the panel (a dangling link, a link loop or a directory is refused)`
      )
    }
  }
  const certData = await load(certPath, 'certificate')
  const keyData = await load(keyPath, 'key')
  if (!textBeforeMarker(certData, '-----BEGIN CERTIFICATE-----')) {
    throw new ExternalDbConfigError(`The certificate ${certPath} is not a PEM certificate (DER files and a byte order mark are refused)`)
  }
  if (!textBeforeMarker(keyData, '-----BEGIN ')) {
    throw new ExternalDbConfigError(`The key ${keyPath} is not a PEM private key (DER files and a byte order mark are refused)`)
  }
  let x509: X509Certificate
  try {
    x509 = new X509Certificate(certData)
  } catch {
    throw new ExternalDbConfigError(`The certificate ${certPath} is not a PEM certificate`)
  }
  let privateKey
  try {
    privateKey = createPrivateKey(keyData)
  } catch {
    throw new ExternalDbConfigError(`The key ${keyPath} is not a usable private key (an encrypted key is not supported)`)
  }
  if (!x509.checkPrivateKey(privateKey)) {
    throw new ExternalDbConfigError(`The certificate ${certPath} and the key ${keyPath} do not belong together`)
  }
  let oid = ''
  try {
    oid = signatureAlgorithmOid(x509.raw)
  } catch {
    // an unreadable algorithm is not on the allow-list
  }
  if (!SAFE_SIGNATURE_OIDS.has(oid)) {
    throw new ExternalDbConfigError(
      `The certificate ${certPath} uses a signature algorithm that clients refuse (${oid || 'unknown'}): use SHA-256 or stronger`
    )
  }
  const forHost = /^[0-9.]+$/.test(host) ? x509.checkIP(host) : x509.checkHost(host)
  if (forHost === undefined) {
    throw new ExternalDbConfigError(`The certificate ${certPath} is not valid for ${host} (EXTERNAL_DB_HOST): verify-full clients would refuse it`)
  }
  if (now < new Date(x509.validFrom) || now >= new Date(x509.validTo)) {
    throw new ExternalDbConfigError(
      `The certificate ${certPath} is outside its validity period (${x509.validFrom} to ${x509.validTo})`
    )
  }
  const sha = (data: Buffer) => createHash('sha256').update(data).digest('hex')
  const certHash = sha(certData)
  const keyHash = sha(keyData)
  const name = sha(Buffer.from(`${certHash}:${keyHash}`)).slice(0, 16)
  const copies = path.join(dir, OPERATOR_TLS_DIR)
  return { cert: path.join(copies, `${name}.crt`), key: path.join(copies, `${name}.key`), certHash, keyHash, certData, keyData }
}

const OPERATOR_TLS_DIR = 'tls-operator'
const OPERATOR_COPY = /^[0-9a-f]{16}\.(crt|key)$/

/** Write the checked bytes beside the pooler's other state (key 0600), through a temp file and a rename. */
async function storeOperatorTls(operator: OperatorTls): Promise<void> {
  const copies = path.dirname(operator.cert)
  await fs.mkdir(copies, { recursive: true, mode: 0o700 })
  await fs.chmod(copies, 0o700)
  const put = async (file: string, data: Buffer, mode: number) => {
    const have = await fs.readFile(file).catch(() => null)
    if (have && have.equals(data)) return
    const tmp = `${file}.${randomBytes(6).toString('hex')}.tmp`
    try {
      await fs.writeFile(tmp, data, { flag: 'wx', mode })
      await fs.chmod(tmp, mode)
      await fs.rename(tmp, file)
    } catch (error) {
      await fs.unlink(tmp).catch(() => undefined)
      throw error
    }
  }
  await put(operator.key, operator.keyData, 0o600)
  await put(operator.cert, operator.certData, 0o644)
}

/**
 * `docker run -v src:dst:opts` splits on `:` and `,`; a source outside this alphabet would make the
 * run fail after the working pooler was already taken down. Refuse it first.
 */
function assertMountable(file: string): void {
  if (!/^\/[A-Za-z0-9._/-]+$/.test(file)) {
    throw new ExternalDbConfigError(
      `${file} cannot be mounted into the pooler: the data directory path may contain only letters, digits and . _ - /`
    )
  }
}

/** Remove copies of certificates that are no longer the one in use (renewals leave one pair each). */
async function pruneOperatorTls(dir: string, keep: string[]): Promise<void> {
  const copies = path.join(dir, OPERATOR_TLS_DIR)
  const names = await fs.readdir(copies).catch(() => [] as string[])
  const kept = new Set(keep.map((file) => path.basename(file)))
  for (const name of names) {
    if (OPERATOR_COPY.test(name) && !kept.has(name)) await fs.unlink(path.join(copies, name)).catch(() => undefined)
  }
}

/* ------------------------------------------------------------------------------------------ */
/* Identity of the pooler's stored state                                                      */
/* ------------------------------------------------------------------------------------------ */

type IdentityKind =
  /** The record in the metadata database matches the vault key in use. */
  | 'same'
  /** No record: a new or emptied metadata volume (or an install from before this record existed). */
  | 'empty'
  /** A record written under another vault key (an older `pooler.env` came back, or it was lost). */
  | 'key-changed'

interface PoolerIdentity {
  kind: IdentityKind
  /** Random id of the stored state; every tenant marker is keyed with it. */
  identity: string
  check: string
}

const IDENTITY_FORMAT = /^[0-9a-f]{32}$/

/**
 * 1 when the pooler's own migrations have run in this metadata database, 0 when they have not (a
 * new or emptied volume). The pooler migrates only when it starts.
 */
const MIGRATED_QUERY = "select case when to_regclass('_supavisor.tenants') is null then 0 else 1 end;\n"

/** A one-way check value for the vault key: enough to tell keys apart, useless to recover one. */
function vaultCheck(vaultKey: string): string {
  return createHmac('sha256', vaultKey).update('smbt-vault-check').digest('hex')
}

async function metadataSql(sql: string, deps: PoolerDeps): Promise<string> {
  const r = await deps.run(
    'docker',
    ['exec', '-i', POOLER_DB_CONTAINER, 'psql', '-U', 'supavisor', '-d', '_supabase', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-f', '-'],
    { input: sql, timeoutMs: 30_000 }
  )
  if (r.code !== 0) {
    throw new Error(`the pooler's metadata database refused a statement: ${r.stderr.trim().slice(0, 160)}`)
  }
  return r.stdout.trim()
}

/**
 * Compare what the pooler's metadata database holds with the vault key in `pooler.env`. The rows in
 * that volume (tenants, their encrypted passwords) and `pooler.env` + the tenant markers (under
 * DATA_PATH) are restored, lost and recreated independently of each other; this record, kept next
 * to the rows, is the one thing that says which key the rows were written under. Read only here:
 * it is written after the pooler is healthy (`storeIdentity`), so a failed step is found again.
 */
async function readIdentity(vaultKey: string, deps: PoolerDeps): Promise<PoolerIdentity> {
  const check = vaultCheck(vaultKey)
  const out = await metadataSql(
    'create schema if not exists smbt;\n' +
      'create table if not exists smbt.state (id integer primary key check (id = 1), vault_check text not null, identity text not null);\n' +
      'select vault_check || \' \' || identity from smbt.state where id = 1;\n',
    deps
  )
  const [storedCheck, storedIdentity] = out.split(' ')
  if (storedCheck === check && IDENTITY_FORMAT.test(storedIdentity ?? '')) {
    return { kind: 'same', identity: storedIdentity, check }
  }
  return { kind: out === '' ? 'empty' : 'key-changed', identity: randomBytes(16).toString('hex'), check }
}

async function storeIdentity(id: PoolerIdentity, deps: PoolerDeps): Promise<void> {
  if (!/^[0-9a-f]{64}$/.test(id.check) || !IDENTITY_FORMAT.test(id.identity)) throw new Error('invalid pooler identity')
  await metadataSql(
    `insert into smbt.state (id, vault_check, identity) values (1, '${id.check}', '${id.identity}') ` +
      'on conflict (id) do update set vault_check = excluded.vault_check, identity = excluded.identity;\n',
    deps
  )
}

/**
 * The `docker run` for the pooler, split at the image so the config label can go in between. Pure.
 * The fingerprint is a hash of exactly this list plus the content of the files it mounts, so no
 * input to the pooler (image, ports, bind address, environment, mounts, lockdown) can change
 * without the container being recreated.
 */
export function buildPoolerRunArgs(
  config: ExternalDbConfig,
  files: { cert: string; key: string },
  envFile: string
): { options: string[]; image: string[] } {
  return {
    options: [
      'run', '-d', '--name', POOLER_CONTAINER, '--restart', 'unless-stopped', '--network', POOLER_NETWORK,
      '--label', `${MANAGED_LABEL}=pooler`, '--env-file', envFile,
      ...NO_FORWARDING, ...NO_NEW_PRIVILEGES,
      '-p', `${config.bind}:${config.sessionPort}:5432`,
      '-p', `${config.bind}:${config.transactionPort}:6543`,
      '-e', 'PORT=4000', '-e', 'PROXY_PORT_SESSION=5432', '-e', 'PROXY_PORT_TRANSACTION=6543',
      '-e', 'REGION=local', '-e', 'ERL_AFLAGS=-proto_dist inet_tcp', '-e', 'DB_POOL_SIZE=5',
      '-e', 'GLOBAL_DOWNSTREAM_CERT_PATH=/etc/pooler-tls/cert.pem',
      '-e', 'GLOBAL_DOWNSTREAM_KEY_PATH=/etc/pooler-tls/key.pem',
      '-v', `${files.cert}:/etc/pooler-tls/cert.pem:ro`,
      '-v', `${files.key}:/etc/pooler-tls/key.pem:ro`,
      '--health-cmd', 'curl -sSf http://127.0.0.1:4000/api/health', '--health-interval', '10s',
    ],
    image: [POOLER_IMAGE, '/bin/sh', '-c', '/app/bin/migrate && /app/bin/server'],
  }
}

/**
 * The `docker create` for one project's relay. It listens on one port and forwards to the
 * project's own database container and nothing else: the target is derived from the slug and a
 * validated port, never from a caller. Read-only, unprivileged, no capabilities, bounded.
 */
export function buildRelayCreateArgs(slug: string, targetPort: number): { options: string[]; image: string[] } {
  if (!isValidTenantSlug(slug)) throw new ExternalDbConfigError(SLUG_RULE)
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new ExternalDbConfigError('Invalid database port')
  }
  return {
    options: [
      'create', '--name', relayHost(slug), '--restart', 'unless-stopped', '--network', POOLER_NETWORK,
      '--label', `${MANAGED_LABEL}=relay`,
      ...NO_FORWARDING, ...NO_NEW_PRIVILEGES, '--cap-drop', 'ALL',
      '--read-only', '--user', '65534:65534', '--memory', '64m', '--pids-limit', '256',
    ],
    image: [RELAY_IMAGE, `TCP-LISTEN:${RELAY_PORT},fork,reuseaddr,max-children=100`, `TCP:${slug}-db:${targetPort}`],
  }
}

let chain: Promise<unknown> = Promise.resolve()
/** One docker mutation at a time inside this process; a deploy and a sync must not race on create. */
function serialised<T>(fn: () => Promise<T>): Promise<T> {
  const next = chain.then(fn, fn)
  chain = next.catch(() => undefined)
  return next
}

export interface EnsureResult {
  /** True when the pooler container was (re)created. Tenants live in its metadata database, so none need redoing. */
  recreated: boolean
  jwtSecret: string
  /**
   * Keys the per-tenant markers: the API secret, the vault key and the identity of the stored state
   * (a random id kept in the metadata database, replaced whenever that database was emptied or was
   * written under another vault key). A marker therefore only counts while it describes the rows
   * that are really there, however `pooler.env`, the markers and the volume were restored or lost.
   */
  markerKey: string
  /**
   * `pooler.env` was missing and has been generated again while state that depended on the old one
   * (the metadata volume, a running pooler) survived: tenants registered before are unreadable
   * until they are registered again.
   */
  secretsRegenerated: boolean
}

/**
 * The metadata database's own environment file. It holds the one value the database uses (its
 * password) and nothing else: the pooler's other secrets (vault key, API JWT secret, Erlang cookie)
 * have no business in a container that only runs Postgres. Rewritten only when the content differs.
 */
async function ensureDbEnvFile(dir: string, password: string): Promise<string> {
  const file = path.join(dir, 'pooler-db.env')
  const want = `POSTGRES_PASSWORD=${password}\n`
  const have = await fs.readFile(file, 'utf8').catch(() => '')
  if (have !== want) {
    const tmp = path.join(dir, `.pooler-db.env.${randomBytes(6).toString('hex')}`)
    await fs.writeFile(tmp, want, { flag: 'wx', mode: 0o600 })
    await fs.rename(tmp, file)
  }
  return file
}

/** The `docker run` for the pooler's metadata database, split at the image. Pure. */
export function buildPoolerDbRunArgs(dir: string, dbEnvFile: string): { options: string[]; image: string[] } {
  return {
    options: [
      'run', '-d', '--name', POOLER_DB_CONTAINER, '--restart', 'unless-stopped', '--network', POOLER_NETWORK,
      '--label', `${MANAGED_LABEL}=pooler-db`, '--env-file', dbEnvFile,
      ...NO_FORWARDING, ...NO_NEW_PRIVILEGES,
      '-e', 'POSTGRES_USER=supavisor', '-e', 'POSTGRES_DB=_supabase',
      '-v', `${POOLER_DB_VOLUME}:/var/lib/postgresql/data`,
      '-v', `${path.join(dir, 'init')}:/docker-entrypoint-initdb.d:ro`,
    ],
    image: [POOLER_DB_IMAGE],
  }
}

/**
 * Make the metadata database's `supavisor` role use the password in `pooler-db.env`. Postgres only
 * reads POSTGRES_PASSWORD when it first initialises the volume, and the volume (a named volume
 * outside DATA_PATH, kept when the feature is switched off) outlives `pooler.env`: without this, a
 * regenerated password leaves the pooler crash-looping on 28P01. Runs over the container's local
 * socket with the statement on stdin, so the password is in no argument list. Only the characters
 * the panel generates are accepted, so the value cannot leave its quoted literal.
 */
async function alignMetadataRolePassword(password: string, deps: PoolerDeps): Promise<void> {
  if (!/^[A-Za-z0-9]+$/.test(password)) {
    throw new ExternalDbConfigError('POSTGRES_PASSWORD in pooler.env may contain only letters and digits; restore the file or remove the shared pooler')
  }
  let last = ''
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await deps.run(
      'docker',
      ['exec', '-i', POOLER_DB_CONTAINER, 'psql', '-U', 'supavisor', '-d', '_supabase', '-v', 'ON_ERROR_STOP=1', '-f', '-'],
      { input: `alter role supavisor password '${password}';\n`, timeoutMs: 30_000 }
    )
    if (r.code === 0) return
    last = redact(r.stderr.trim(), [password]).slice(0, 160)
    await deps.sleep(1000)
  }
  throw new Error(
    `could not set the password of the pooler's metadata database (${last}). The Docker volume ${POOLER_DB_VOLUME} may belong ` +
      'to another install: switch the feature off and remove that volume to start clean'
  )
}

async function ensureSharedPoolerUnlocked(config: ExternalDbConfig, deps: PoolerDeps): Promise<EnsureResult> {
  const dir = sharedPoolerDir(deps)
  await fs.mkdir(dir, { recursive: true, mode: 0o700 })
  await fs.chmod(dir, 0o700)
  await fs.mkdir(path.join(dir, 'init'), { recursive: true, mode: 0o700 })
  await fs.writeFile(path.join(dir, 'init', '01-supavisor.sql'), 'create schema if not exists _supavisor;\n', { mode: 0o644 })
  await fs.chmod(path.join(dir, 'init'), 0o755)

  const { secrets, created: secretsCreated } = await ensureSecrets(dir)
  // A freshly generated pooler.env next to state that belonged to the old one: see below.
  const volumeSurvived =
    secretsCreated && (await deps.run('docker', ['volume', 'inspect', POOLER_DB_VOLUME])).code === 0
  // Operator files are read and checked first (links resolved once), so a bad pair is refused with
  // nothing replaced; the self-signed pair is generated by this function and only hashed.
  let files: { cert: string; key: string }
  let fileHashes: [string, string]
  let operatorCopies: string[] = []
  if (config.selfSigned) {
    files = await ensureSelfSigned(dir, config.host, deps)
    fileHashes = [await contentHash(files.cert), await contentHash(files.key)]
  } else {
    const operator = await readOperatorTls(config.tlsCertPath as string, config.tlsKeyPath as string, config.host, dir)
    assertMountable(operator.cert)
    assertMountable(operator.key)
    await storeOperatorTls(operator)
    files = { cert: operator.cert, key: operator.key }
    fileHashes = [operator.certHash, operator.keyHash]
    operatorCopies = [operator.cert, operator.key]
  }
  const envFile = path.join(dir, 'pooler.env')
  const dbEnvFile = await ensureDbEnvFile(dir, secrets.POSTGRES_PASSWORD)

  const net = await deps.run('docker', ['network', 'inspect', POOLER_NETWORK])
  if (net.code !== 0) await mustDocker(deps, ['network', 'create', POOLER_NETWORK], 'docker network create')

  // Metadata database.
  const db = await inspect(POOLER_DB_CONTAINER, 'pooler-db', deps)
  if (db && !db.managed) {
    throw new Error(`A container named ${POOLER_DB_CONTAINER} exists that this panel did not create; refusing to touch it`)
  }
  // Its run arguments are fingerprinted like the pooler's, so an install that predates a
  // hardening change gets a replacement container (the data lives in the volume and stays).
  const dbBuilt = buildPoolerDbRunArgs(dir, dbEnvFile)
  const dbFingerprint = fingerprintOf([dbBuilt, await contentHash(dbEnvFile)])
  if (db && db.config !== dbFingerprint) {
    await mustDocker(deps, ['rm', '-f', POOLER_DB_CONTAINER], 'removal of the outdated pooler metadata database')
  }
  if (!db || db.config !== dbFingerprint) {
    await ensureImage(POOLER_DB_IMAGE, deps)
    await mustDocker(
      deps,
      [...dbBuilt.options, '--label', `${CONFIG_LABEL}=${dbFingerprint}`, ...dbBuilt.image],
      'start of the pooler metadata database'
    )
  } else if (!db.running) {
    await mustDocker(deps, ['start', POOLER_DB_CONTAINER], 'start of the pooler metadata database')
  }
  await waitFor(
    async () =>
      (await deps.run('docker', ['exec', POOLER_DB_CONTAINER, 'pg_isready', '-U', 'supavisor', '-d', '_supabase'])).code === 0,
    'The pooler metadata database',
    deps
  )
  await alignMetadataRolePassword(secrets.POSTGRES_PASSWORD, deps)
  // What the metadata volume says about itself, compared with the vault key in pooler.env (see
  // readIdentity). Read before the pooler starts so the pooler's migrations are not skipped.
  const identity = await readIdentity(secrets.VAULT_ENC_KEY, deps)
  const needsMigrate = (await metadataSql(MIGRATED_QUERY, deps)) === '0'

  // The pooler. Its fingerprint covers every input: the run arguments, the content of the
  // certificate, the key and the environment file. A renewed certificate or a changed host
  // therefore replaces the container instead of reporting "unchanged" while serving the old one.
  const built = buildPoolerRunArgs(config, files, envFile)
  const fingerprint = fingerprintOf([built, ...fileHashes, await contentHash(envFile)])
  // A crash between "keep the working pooler under another name" and "start the replacement" leaves
  // that name behind: put it back when nothing runs under the real name, otherwise drop it.
  const leftover = await inspect(POOLER_PREVIOUS, 'pooler', deps)
  if (leftover?.managed) {
    if ((await inspect(POOLER_CONTAINER, 'pooler', deps)) !== null) await deps.run('docker', ['rm', '-f', POOLER_PREVIOUS])
    else await mustDocker(deps, ['rename', POOLER_PREVIOUS, POOLER_CONTAINER], 'restore of the previous pooler')
  }
  const existing = await inspect(POOLER_CONTAINER, 'pooler', deps)
  if (existing && !existing.managed) {
    throw new Error(`A container named ${POOLER_CONTAINER} exists that this panel did not create; refusing to touch it`)
  }
  let recreated = false
  let startedNow = false
  // The working pooler is kept (stopped, under another name) until its replacement is healthy: a
  // replacement that cannot start (port taken, bad mount) or never becomes healthy must not leave
  // the endpoint with no pooler at all.
  let previous = false
  if (existing && existing.config !== fingerprint) {
    await mustDocker(deps, ['stop', POOLER_CONTAINER], 'stop of the outdated pooler')
    const renamed = await deps.run('docker', ['rename', POOLER_CONTAINER, POOLER_PREVIOUS])
    if (renamed.code !== 0) {
      await deps.run('docker', ['start', POOLER_CONTAINER])
      throw new Error(`rename of the outdated pooler failed: ${renamed.stderr.trim().slice(0, 300)}`)
    }
    previous = true
    recreated = true
  } else if (existing && !existing.running) {
    await mustDocker(deps, ['start', POOLER_CONTAINER], 'start of the pooler')
    startedNow = true
  }
  const rollBack = async () => {
    if (!previous) return
    await deps.run('docker', ['rm', '-f', POOLER_CONTAINER])
    await deps.run('docker', ['rename', POOLER_PREVIOUS, POOLER_CONTAINER])
    await deps.run('docker', ['start', POOLER_CONTAINER])
    // Best effort: report the original failure, but do not hand back a pooler that is still booting.
    await waitFor(
      async () => {
        const r = await deps.run('docker', ['inspect', '-f', '{{.State.Health.Status}}', POOLER_CONTAINER])
        return r.code === 0 && r.stdout.trim() === 'healthy'
      },
      'The previous pooler',
      deps
    ).catch(() => undefined)
  }
  try {
    if (!existing || recreated) {
      await ensureImage(POOLER_IMAGE, deps)
      await mustDocker(
        deps,
        [...built.options, '--label', `${CONFIG_LABEL}=${fingerprint}`, ...built.image],
        'start of the pooler'
      )
      recreated = true
      startedNow = true
    }
    // The pooler runs its migrations only when it starts. A metadata volume that was emptied under a
    // running pooler has no tables, so every registration would answer 500 until someone restarts it.
    if (needsMigrate && !startedNow) {
      await mustDocker(deps, ['restart', POOLER_CONTAINER], 'restart of the pooler to migrate its metadata database')
    }
    try {
      await waitFor(
        async () => {
          const r = await deps.run('docker', ['inspect', '-f', '{{.State.Health.Status}}', POOLER_CONTAINER])
          return r.code === 0 && r.stdout.trim() === 'healthy'
        },
        'The pooler',
        deps
      )
    } catch (error) {
      throw new Error(
        `${error instanceof Error ? error.message : String(error)}: see \`docker logs ${POOLER_CONTAINER}\`. ` +
          `Its metadata lives in the Docker volume ${POOLER_DB_VOLUME}.`
      )
    }
  } catch (error) {
    await rollBack()
    throw error
  }
  if (previous) await deps.run('docker', ['rm', '-f', POOLER_PREVIOUS])
  await pruneOperatorTls(dir, operatorCopies)
  // Written last: a step that failed above leaves the old record, so the next call sees the same
  // difference and repairs it again.
  if (identity.kind !== 'same') await storeIdentity(identity, deps)

  // A pooler.env that was generated again while the pooler or its metadata volume survived carries
  // a new vault key: every tenant stored under the old one is unreadable. The pooler had to be
  // replaced (its API secret changed) and each tenant must be registered again; the markers are
  // keyed by the vault key, so no tenant is mistaken for "unchanged". Say so, once.
  const secretsRegenerated = secretsCreated && (volumeSurvived || Boolean(existing))
  if (secretsRegenerated) {
    console.warn(
      `External database: ${envFile} was missing and has been generated again while the pooler or its volume ` +
        `${POOLER_DB_VOLUME} still existed. Other projects' endpoints stay dead until their next deploy or ` +
        'POST /api/external-db/sync registers them again.'
    )
  }
  return {
    recreated,
    jwtSecret: secrets.API_JWT_SECRET,
    markerKey: `${secrets.API_JWT_SECRET}:${secrets.VAULT_ENC_KEY}:${identity.identity}`,
    secretsRegenerated,
  }
}

/** Create or repair the shared pooler. Idempotent: a healthy, unchanged pooler costs a few inspects. */
export function ensureSharedPooler(config: ExternalDbConfig, deps: PoolerDeps = defaultDeps): Promise<EnsureResult> {
  return serialised(() => ensureSharedPoolerUnlocked(config, deps))
}

/* ------------------------------------------------------------------------------------------ */
/* Management API                                                                             */
/* ------------------------------------------------------------------------------------------ */

/**
 * Strip secrets from text that is about to be returned or logged: the values the caller knows, plus
 * anything shaped like a bearer token or JWT, whoever echoed it (curl, docker, the pooler).
 */
function redact(text: string, secrets: string[]): string {
  let out = text
  for (const secret of secrets) if (secret.length >= 4) out = out.split(secret).join('***')
  return out
    .replace(/Bearer\s+\S+/gi, 'Bearer ***')
    .replace(/[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '***')
}

/** One call to the pooler's management API from inside its container; secrets travel on stdin. */
async function poolerApi(
  deps: PoolerDeps,
  jwtSecret: string,
  method: 'GET' | 'PUT' | 'DELETE',
  apiPath: string,
  body?: unknown,
  redactions: string[] = []
): Promise<{ status: number }> {
  const config = curlConfig({
    method,
    url: `http://127.0.0.1:4000${apiPath}`,
    bearer: signPoolerJwt(jwtSecret),
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const r = await deps.run(
    'docker',
    ['exec', '-i', POOLER_CONTAINER, 'curl', '-sS', '--max-time', '30', '-w', '\n%{http_code}', '-K', '-'],
    { input: config, timeoutMs: 45_000 }
  )
  if (r.code !== 0) {
    throw new Error(`pooler API unreachable: ${redact(r.stderr.trim(), redactions).slice(0, 200)}`)
  }
  const cut = r.stdout.lastIndexOf('\n')
  const status = Number(r.stdout.slice(cut + 1).trim())
  // The response body is deliberately dropped: it is the one place a password could come back (an
  // echoed request, a validation message), and every caller's error text would then carry it.
  return { status }
}

/* ------------------------------------------------------------------------------------------ */
/* Tenants                                                                                    */
/* ------------------------------------------------------------------------------------------ */

export type PoolerTenantResult =
  | { status: 'disabled' }
  | { status: 'registered' | 'unchanged' }
  | { status: 'error'; detail: string }

export interface TenantDatabase {
  slug: string
  /** The project's stored env (`POSTGRES_PASSWORD`, `POSTGRES_PORT`). */
  env: Record<string, string>
}

function tenantMarker(dir: string, slug: string): string {
  return path.join(dir, 'tenants', `${slug}.hmac`)
}

/**
 * Make sure a project has its relay: created on the private network, attached to the project's
 * network, running, and built from the current arguments. A relay that differs from what the panel
 * would build now (new image, other database port) is replaced. A foreign container with the
 * relay's name is never touched.
 */
function ensureRelay(slug: string, targetPort: number, deps: PoolerDeps): Promise<void> {
  return serialised(async () => {
    const built = buildRelayCreateArgs(slug, targetPort)
    const fingerprint = fingerprintOf(built)
    const name = relayHost(slug)
    const tenantNet = `${slug}_default`

    const existing = await inspect(name, 'relay', deps)
    if (existing && !existing.managed) {
      throw new Error(`A container named ${name} exists that this panel did not create; refusing to touch it`)
    }
    const stale = !existing || existing.config !== fingerprint
    if (existing && stale) await mustDocker(deps, ['rm', '-f', name], 'removal of the outdated relay')
    if (stale) {
      await ensureImage(RELAY_IMAGE, deps)
      await mustDocker(
        deps,
        [...built.options, '--label', `${CONFIG_LABEL}=${fingerprint}`, ...built.image],
        'creation of the relay'
      )
    }

    const join = await deps.run('docker', ['network', 'connect', tenantNet, name])
    if (join.code !== 0 && !/already exists/i.test(join.stderr)) {
      // A relay that cannot reach its project is useless and would pin the private network: undo it.
      if (stale) await deps.run('docker', ['rm', '-f', name])
      throw new Error(`could not join ${tenantNet}: ${join.stderr.trim().slice(0, 160)}`)
    }
    if (stale || !existing?.running) await mustDocker(deps, ['start', name], 'start of the relay')
  })
}

/** Remove one project's relay. Safe when there is none; refuses a foreign container of that name. */
function removeRelay(slug: string, deps: PoolerDeps): Promise<{ problem?: string }> {
  return serialised(async () => {
    const name = relayHost(slug)
    const existing = await inspect(name, 'relay', deps)
    if (!existing) return {}
    if (!existing.managed) return { problem: `a container named ${name} exists that this panel did not create; left alone` }
    const r = await deps.run('docker', ['rm', '-f', name])
    if (r.code !== 0 && !/no such container/i.test(r.stderr)) {
      return { problem: `could not remove the relay ${name}: ${r.stderr.trim().slice(0, 160)}` }
    }
    return {}
  })
}

/**
 * The database the project's data is in, read from its running database container (the source of
 * truth, see `tenant-database.ts`). A project whose container does not exist cannot be reached
 * anyway, so it is reported instead of guessed.
 */
async function projectDatabase(slug: string, deps: PoolerDeps): Promise<string> {
  const r = await deps.run('docker', inspectEnvArgs(slug))
  if (r.code !== 0) throw new Error(`the database container of ${slug} was not found: deploy the project first`)
  return databaseFromEnvLines(r.stdout.split('\n'))
}

/**
 * Leave the `postgres` role able to do what `supabase db push` does in the project's database:
 * create schemas (it creates `supabase_migrations`, which needs CREATE on the database) and create
 * tables in `public` (every ordinary migration). A project born with
 * `POSTGRES_DB=supabase_multitenant` has that database created by an init script that gives
 * `postgres` neither, so db push is refused with "permission denied for database" or "permission
 * denied for schema public". Deploy also reconciles the `public` grants, but only inside the
 * shared-gateway step, which can fail or be skipped; an endpoint that is shown must not depend on
 * it. Both are repaired here, in the database the URL names, on every registration and sync.
 * Only the `postgres` role is touched: the API roles' grants (anon, authenticated, service_role)
 * and any revoke the project made on them are never changed by turning external access on.
 * Idempotent; statements travel on stdin and the name is already restricted to `[A-Za-z0-9_]+`.
 */
async function ensureDatabaseCreate(slug: string, database: string, port: number, deps: PoolerDeps): Promise<void> {
  if (!/^[A-Za-z0-9_]+$/.test(database)) throw new ExternalDbConfigError('Invalid database name')
  const probe =
    `select has_database_privilege('postgres', '${database}', 'CREATE') ` +
    `and has_schema_privilege('postgres', 'public', 'CREATE')`
  const base = ['exec', '-i', `${slug}-db`, 'psql', '-U', 'supabase_admin', '-p', String(port), '-d', database, '-v', 'ON_ERROR_STOP=1']
  const have = await deps.run('docker', [...base, '-tA', '-f', '-'], { input: probe, timeoutMs: 30_000 })
  if (have.code === 0 && have.stdout.trim() === 't') return
  const fix = await deps.run('docker', [...base, '-f', '-'], {
    input: `grant create on database "${database}" to postgres;\ngrant create, usage on schema public to postgres;`,
    timeoutMs: 30_000,
  })
  if (fix.code !== 0) {
    throw new Error(`could not let postgres create in ${database}: ${fix.stderr.trim().slice(0, 160)}`)
  }
}

async function registerOne(
  tenant: TenantDatabase,
  ctx: { jwtSecret: string; markerKey: string; dir: string },
  deps: PoolerDeps
): Promise<PoolerTenantResult> {
  const { slug, env } = tenant
  if (!isValidTenantSlug(slug)) return { status: 'error', detail: SLUG_RULE }
  const password = env.POSTGRES_PASSWORD ?? ''
  const portText = env.POSTGRES_PORT ?? '5432'
  try {
    if (!/^[0-9]{1,5}$/.test(portText)) throw new ExternalDbConfigError('Invalid database port')
    const database = await projectDatabase(slug, deps)
    const registration = buildTenantRegistration({
      slug,
      dbHost: relayHost(slug),
      dbPort: RELAY_PORT,
      database,
      password,
    })
    // `supabase db push` must work through this endpoint, not only `select 1`.
    await ensureDatabaseCreate(slug, database, Number(portText), deps)

    // The relay joins the project's network; the pooler never does.
    await ensureRelay(slug, Number(portText), deps)

    // An unchanged tenant is left alone: updating a tenant makes Supavisor terminate its pools,
    // which would cut live client connections on every deploy and every sync.
    const fingerprint = createHmac('sha256', ctx.markerKey).update(JSON.stringify(registration)).digest('hex')
    const marker = tenantMarker(ctx.dir, slug)
    const known = await fs.readFile(marker, 'utf8').catch(() => '')
    if (known === fingerprint) {
      const present = await poolerApi(deps, ctx.jwtSecret, 'GET', `/api/tenants/${slug}`)
      if (present.status === 200) return { status: 'unchanged' }
    }

    const put = await poolerApi(deps, ctx.jwtSecret, 'PUT', `/api/tenants/${slug}`, registration, [password])
    if (put.status !== 200 && put.status !== 201) {
      return { status: 'error', detail: `pooler answered ${put.status}` }
    }
    await fs.mkdir(path.dirname(marker), { recursive: true, mode: 0o700 })
    await fs.writeFile(marker, fingerprint, { mode: 0o600 })
    return { status: 'registered' }
  } catch (error) {
    return { status: 'error', detail: redact(error instanceof Error ? error.message : String(error), [password]) }
  }
}

/**
 * The feature is switched off (EXTERNAL_DB_HOST unset): remove whatever an earlier run left, so \"off\"
 * means no published port and no relay on a tenant network, whichever call notices first. With
 * nothing installed this only looks (docker inspect / ps). It never throws and reports `disabled`.
 */
async function switchOff(deps: PoolerDeps): Promise<PoolerTenantResult> {
  try {
    const off = await serialised(() => disableExternalDb(deps))
    for (const f of off.failed) console.warn(`External database: could not remove ${f.name}: ${f.detail}`)
  } catch (error) {
    console.warn('External database: switching off failed:', error instanceof Error ? error.message : error)
  }
  return { status: 'disabled' }
}

function describeConfigError(error: unknown): PoolerTenantResult {
  return { status: 'error', detail: error instanceof Error ? error.message : String(error) }
}

/**
 * Make one project reachable through the pooler. Never throws: deploy must not fail because the
 * optional external endpoint could not be set up.
 */
export async function registerTenantOnPooler(
  tenant: TenantDatabase,
  deps: PoolerDeps = defaultDeps
): Promise<PoolerTenantResult> {
  let config: ExternalDbConfig | null
  try {
    config = loadExternalDbConfig(deps.env)
  } catch (error) {
    return describeConfigError(error)
  }
  if (!config) return switchOff(deps)
  if (!isValidTenantSlug(tenant.slug)) return { status: 'error', detail: SLUG_RULE }
  try {
    const ensured = await ensureSharedPooler(config, deps)
    return await registerOne(tenant, { jwtSecret: ensured.jwtSecret, markerKey: ensured.markerKey, dir: sharedPoolerDir(deps) }, deps)
  } catch (error) {
    return describeConfigError(error)
  }
}

/**
 * Remove a project from the pooler (login, marker, relay). Safe when nothing was ever set up. It
 * does not depend on the feature still being switched on: a project that is deleted must always
 * let go of its network, or `compose down` cannot remove it.
 */
export async function unregisterTenantFromPooler(slug: string, deps: PoolerDeps = defaultDeps): Promise<PoolerTenantResult> {
  if (!isValidTenantSlug(slug)) return { status: 'error', detail: SLUG_RULE }
  try {
    // Switched off: take the whole feature down (this project's relay included).
    let configured = true
    try {
      configured = loadExternalDbConfig(deps.env) !== null
    } catch {
      // A broken value is not "off": fall through and release only this project.
    }
    if (!configured) return await switchOff(deps)
    const pooler = await inspect(POOLER_CONTAINER, 'pooler', deps)
    const relay = await inspect(relayHost(slug), 'relay', deps)
    if (!pooler?.managed && !relay?.managed) return { status: 'disabled' }
    const dir = sharedPoolerDir(deps)
    // Each step runs whatever the others did: the relay must always let go of the project's
    // network, or `compose down` cannot remove it and the delete is stuck.
    const problems: string[] = []
    if (pooler?.managed && pooler.running) {
      try {
        const secrets = parseEnvFile(await fs.readFile(path.join(dir, 'pooler.env'), 'utf8'))
        const del = await poolerApi(deps, secrets.API_JWT_SECRET ?? '', 'DELETE', `/api/tenants/${slug}`)
        if (del.status !== 204 && del.status !== 404) {
          problems.push(`pooler answered ${del.status} to the delete`)
        }
      } catch (error) {
        problems.push(error instanceof Error ? error.message : String(error))
      }
    }
    await fs.unlink(tenantMarker(dir, slug)).catch(() => undefined)
    const gone = await removeRelay(slug, deps)
    if (gone.problem) problems.push(gone.problem)
    return problems.length > 0 ? { status: 'error', detail: problems.join('; ') } : { status: 'registered' }
  } catch (error) {
    return describeConfigError(error)
  }
}

/**
 * Take the whole feature down: every relay, the pooler (which un-publishes its ports) and its
 * metadata database. Volumes, certificates and `pooler.env` stay, and the tenant markers are
 * dropped, so switching the feature on again registers everyone afresh. Only containers this panel
 * labelled are touched.
 */
async function disableExternalDb(
  deps: PoolerDeps
): Promise<{ removed: string[]; failed: Array<{ name: string; detail: string }> }> {
  const removed: string[] = []
  const failed: Array<{ name: string; detail: string }> = []
  const listed = await deps.run('docker', ['ps', '-a', '--filter', `label=${MANAGED_LABEL}=relay`, '--format', '{{.Names}}'])
  const relays =
    listed.code === 0
      ? listed.stdout.split('\n').map((n) => n.trim()).filter((n) => /^[a-z0-9-]{1,60}-xr$/.test(n))
      : []
  const targets: Array<[string, Kind]> = [
    ...relays.map((n): [string, Kind] => [n, 'relay']),
    [POOLER_CONTAINER, 'pooler'],
    [POOLER_PREVIOUS, 'pooler'],
    [POOLER_DB_CONTAINER, 'pooler-db'],
  ]
  for (const [name, kind] of targets) {
    const found = await inspect(name, kind, deps)
    if (!found || !found.managed) continue
    const r = await deps.run('docker', ['rm', '-f', name])
    if (r.code === 0) removed.push(name)
    else failed.push({ name, detail: r.stderr.trim().slice(0, 160) })
  }
  if (removed.length > 0) {
    await deps.run('docker', ['network', 'rm', POOLER_NETWORK])
    await fs.rm(path.join(sharedPoolerDir(deps), 'tenants'), { recursive: true, force: true }).catch(() => undefined)
  }
  return { removed, failed }
}

/**
 * Runs one tenant's registration under the owner of that tenant's lifecycle (the panel passes
 * `runUnlessDeleting` for the project's folder). The default runs it directly.
 */
export type TenantGuard = <T>(slug: string, fn: () => Promise<T>) => Promise<T>

export interface ExternalDbSyncResult {
  enabled: boolean
  registered: string[]
  unchanged: string[]
  skipped: Array<{ slug: string; detail: string }>
  recreated: boolean
  /** Containers removed because the feature is switched off. */
  removed: string[]
}

/**
 * Re-derive every registration from the stored projects. A tenant that fails is skipped. With the
 * feature off this removes what an earlier run left behind, so "off" means no port is published.
 */
export async function syncExternalDb(
  projects: TenantDatabase[],
  deps: PoolerDeps = defaultDeps,
  guard: TenantGuard = (_slug, fn) => fn()
): Promise<ExternalDbSyncResult> {
  const result: ExternalDbSyncResult = { enabled: false, registered: [], unchanged: [], skipped: [], recreated: false, removed: [] }
  const config = loadExternalDbConfig(deps.env)
  if (!config) {
    const off = await serialised(() => disableExternalDb(deps))
    result.removed = off.removed
    for (const f of off.failed) result.skipped.push({ slug: f.name, detail: f.detail })
    return result
  }
  result.enabled = true
  const ensured = await ensureSharedPooler(config, deps)
  result.recreated = ensured.recreated
  const dir = sharedPoolerDir(deps)
  for (const project of projects) {
    // The guard refuses a project whose delete is running (or ran while this call queued): a relay
    // created then would sit on the network the delete is removing and pin it.
    let outcome: PoolerTenantResult
    try {
      outcome = await guard(project.slug, () => registerOne(project, { jwtSecret: ensured.jwtSecret, markerKey: ensured.markerKey, dir }, deps))
    } catch (error) {
      outcome = { status: 'error', detail: error instanceof Error ? error.message : String(error) }
    }
    if (outcome.status === 'registered') result.registered.push(project.slug)
    else if (outcome.status === 'unchanged') result.unchanged.push(project.slug)
    else result.skipped.push({ slug: project.slug, detail: outcome.status === 'error' ? outcome.detail : outcome.status })
  }
  return result
}
