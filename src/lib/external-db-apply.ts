/**
 * External database access (#164, ADR-0004): the half that touches the machine.
 *
 * Owns one shared Supavisor (`smbt-shared-pooler`) plus a private metadata Postgres
 * (`smbt-shared-pooler-db`) and keeps the pooler in step with the projects: joined to each
 * tenant's compose network, registered as a tenant (TLS enforced, one login), and removed again on
 * delete. Everything is opt-in through `EXTERNAL_DB_HOST` (see `external-db.ts`); with it unset no
 * function here runs a single docker command except the cleanup of a pooler that already exists.
 *
 * Failure policy (constitution II): nothing here throws into a project's deploy or delete. A tenant
 * that cannot be registered is reported and skipped, and `syncExternalDb` carries on with the next.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { promises as fs } from 'node:fs'
import path from 'node:path'

import { runWithStdin } from './exec-stdin'
import {
  ExternalDbConfigError,
  buildTenantRegistration,
  curlConfig,
  isValidTenantSlug,
  loadExternalDbConfig,
  signPoolerJwt,
  type ExternalDbConfig,
} from './external-db'
import { DEFAULT_DATA_DIR, ENV_DATA_PATH, getMode } from './paths'

export const POOLER_CONTAINER = 'smbt-shared-pooler'
export const POOLER_DB_CONTAINER = 'smbt-shared-pooler-db'
export const POOLER_NETWORK = 'smbt-shared-pooler-net'
export const POOLER_DB_VOLUME = 'smbt-shared-pooler-pgdata'
export const POOLER_IMAGE = 'supabase/supavisor:2.10.6'
export const POOLER_DB_IMAGE = 'postgres:16-alpine'
const MANAGED_LABEL = 'ail.smt.managed'
const CONFIG_LABEL = 'ail.smt.pooler-config'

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

const SECRET_KEYS = ['SECRET_KEY_BASE', 'VAULT_ENC_KEY', 'API_JWT_SECRET', 'METRICS_JWT_SECRET', 'DATABASE_URL', 'POSTGRES_PASSWORD'] as const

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
      `DATABASE_URL=ecto://supavisor:${dbPassword}@${POOLER_DB_CONTAINER}:5432/_supabase`,
    ].join('\n') + '\n'
  )
}

/**
 * Create `pooler.env` once and never rewrite it: `VAULT_ENC_KEY` encrypts every stored tenant
 * password, so a regenerated key would orphan them. The file appears atomically at mode 0600
 * (written under a private name, then hard-linked), so a crash or a second panel process never
 * sees a half-written or world-readable file.
 */
async function ensureSecrets(dir: string): Promise<Record<string, string>> {
  const file = path.join(dir, 'pooler.env')
  const read = async () => {
    const parsed = parseEnvFile(await fs.readFile(file, 'utf8'))
    for (const key of SECRET_KEYS) {
      if (!parsed[key]) throw new ExternalDbConfigError(`${file} is missing ${key}; restore it or remove the shared pooler`)
    }
    return parsed
  }
  try {
    return await read()
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
  }
  const tmp = path.join(dir, `.pooler.env.${randomBytes(6).toString('hex')}`)
  await fs.writeFile(tmp, generateSecretsFile(), { flag: 'wx', mode: 0o600 })
  try {
    await fs.link(tmp, file)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  } finally {
    await fs.unlink(tmp).catch(() => undefined)
  }
  return read()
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

interface Inspected {
  running: boolean
  managed: boolean
  config: string
}

async function inspect(name: string, deps: PoolerDeps): Promise<Inspected | null> {
  const r = await deps.run('docker', [
    'inspect',
    '-f',
    `{{.State.Running}}|{{index .Config.Labels "${MANAGED_LABEL}"}}|{{index .Config.Labels "${CONFIG_LABEL}"}}`,
    name,
  ])
  if (r.code !== 0) return null
  const [running, managed, config] = r.stdout.trim().split('|')
  return { running: running === 'true', managed: managed === 'true', config: config ?? '' }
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

function configFingerprint(config: ExternalDbConfig, files: { cert: string; key: string }): string {
  return createHash('sha256')
    .update(
      JSON.stringify([POOLER_IMAGE, config.bind, config.sessionPort, config.transactionPort, files.cert, files.key])
    )
    .digest('hex')
    .slice(0, 16)
}

let chain: Promise<unknown> = Promise.resolve()
/** One docker mutation at a time inside this process; a deploy and a sync must not race on create. */
function serialised<T>(fn: () => Promise<T>): Promise<T> {
  const next = chain.then(fn, fn)
  chain = next.catch(() => undefined)
  return next
}

export interface EnsureResult {
  /** True when the pooler container was (re)created: tenant network joins are gone and need redoing. */
  recreated: boolean
  /** True when an existing pooler was replaced (new ports or certificate): other tenants must rejoin. */
  replaced: boolean
  jwtSecret: string
}

async function ensureSharedPoolerUnlocked(config: ExternalDbConfig, deps: PoolerDeps): Promise<EnsureResult> {
  const dir = sharedPoolerDir(deps)
  await fs.mkdir(dir, { recursive: true, mode: 0o700 })
  await fs.chmod(dir, 0o700)
  await fs.mkdir(path.join(dir, 'init'), { recursive: true, mode: 0o700 })
  await fs.writeFile(path.join(dir, 'init', '01-supavisor.sql'), 'create schema if not exists _supavisor;\n', { mode: 0o644 })
  await fs.chmod(path.join(dir, 'init'), 0o755)

  const secrets = await ensureSecrets(dir)
  const files = config.selfSigned
    ? await ensureSelfSigned(dir, config.host, deps)
    : { cert: config.tlsCertPath as string, key: config.tlsKeyPath as string }
  const envFile = path.join(dir, 'pooler.env')

  const net = await deps.run('docker', ['network', 'inspect', POOLER_NETWORK])
  if (net.code !== 0) await mustDocker(deps, ['network', 'create', POOLER_NETWORK], 'docker network create')

  // Metadata database.
  const labels = ['--label', `${MANAGED_LABEL}=true`]
  const db = await inspect(POOLER_DB_CONTAINER, deps)
  if (db && !db.managed) {
    throw new Error(`A container named ${POOLER_DB_CONTAINER} exists that this panel did not create; refusing to touch it`)
  }
  if (!db) {
    await ensureImage(POOLER_DB_IMAGE, deps)
    await mustDocker(
      deps,
      [
        'run', '-d', '--name', POOLER_DB_CONTAINER, '--restart', 'unless-stopped', '--network', POOLER_NETWORK,
        ...labels, '--env-file', envFile, '-e', 'POSTGRES_USER=supavisor', '-e', 'POSTGRES_DB=_supabase',
        '-v', `${POOLER_DB_VOLUME}:/var/lib/postgresql/data`,
        '-v', `${path.join(dir, 'init')}:/docker-entrypoint-initdb.d:ro`,
        POOLER_DB_IMAGE,
      ],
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

  // The pooler.
  const fingerprint = configFingerprint(config, files)
  const existing = await inspect(POOLER_CONTAINER, deps)
  if (existing && !existing.managed) {
    throw new Error(`A container named ${POOLER_CONTAINER} exists that this panel did not create; refusing to touch it`)
  }
  let recreated = false
  const replaced = Boolean(existing && existing.config !== fingerprint)
  if (existing && existing.config !== fingerprint) {
    await mustDocker(deps, ['rm', '-f', POOLER_CONTAINER], 'removal of the outdated pooler')
    recreated = true
  } else if (existing && !existing.running) {
    await mustDocker(deps, ['start', POOLER_CONTAINER], 'start of the pooler')
  }
  if (!existing || recreated) {
    await ensureImage(POOLER_IMAGE, deps)
    await mustDocker(
      deps,
      [
        'run', '-d', '--name', POOLER_CONTAINER, '--restart', 'unless-stopped', '--network', POOLER_NETWORK,
        ...labels, '--label', `${CONFIG_LABEL}=${fingerprint}`, '--env-file', envFile,
        '-p', `${config.bind}:${config.sessionPort}:5432`,
        '-p', `${config.bind}:${config.transactionPort}:6543`,
        '-e', 'PORT=4000', '-e', 'PROXY_PORT_SESSION=5432', '-e', 'PROXY_PORT_TRANSACTION=6543',
        '-e', 'REGION=local', '-e', 'ERL_AFLAGS=-proto_dist inet_tcp', '-e', 'DB_POOL_SIZE=5',
        '-e', 'GLOBAL_DOWNSTREAM_CERT_PATH=/etc/pooler-tls/cert.pem',
        '-e', 'GLOBAL_DOWNSTREAM_KEY_PATH=/etc/pooler-tls/key.pem',
        '-v', `${files.cert}:/etc/pooler-tls/cert.pem:ro`,
        '-v', `${files.key}:/etc/pooler-tls/key.pem:ro`,
        '--health-cmd', 'curl -sSf http://127.0.0.1:4000/api/health', '--health-interval', '10s',
        POOLER_IMAGE, '/bin/sh', '-c', '/app/bin/migrate && /app/bin/server',
      ],
      'start of the pooler'
    )
    recreated = true
  }
  await waitFor(
    async () => {
      const r = await deps.run('docker', ['inspect', '-f', '{{.State.Health.Status}}', POOLER_CONTAINER])
      return r.code === 0 && r.stdout.trim() === 'healthy'
    },
    'The pooler',
    deps
  )

  return { recreated, replaced, jwtSecret: secrets.API_JWT_SECRET }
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
  /** The project's stored env (`POSTGRES_PASSWORD`, `POSTGRES_PORT`, `POSTGRES_DB`). */
  env: Record<string, string>
}

function tenantMarker(dir: string, slug: string): string {
  return path.join(dir, 'tenants', `${slug}.hmac`)
}

async function registerOne(
  tenant: TenantDatabase,
  ctx: { jwtSecret: string; dir: string },
  deps: PoolerDeps
): Promise<PoolerTenantResult> {
  const { slug, env } = tenant
  if (!isValidTenantSlug(slug)) return { status: 'error', detail: 'invalid project slug' }
  const password = env.POSTGRES_PASSWORD ?? ''
  const portText = env.POSTGRES_PORT ?? '5432'
  try {
    if (!/^[0-9]{1,5}$/.test(portText)) throw new ExternalDbConfigError('Invalid database port')
    const registration = buildTenantRegistration({
      slug,
      dbHost: `${slug}-db`,
      dbPort: Number(portText),
      database: env.POSTGRES_DB ?? 'postgres',
      password,
    })

    const net = `${slug}_default`
    const join = await deps.run('docker', ['network', 'connect', net, POOLER_CONTAINER])
    if (join.code !== 0 && !/already exists/i.test(join.stderr)) {
      return { status: 'error', detail: `could not join ${net}: ${join.stderr.trim().slice(0, 160)}` }
    }

    // An unchanged tenant is left alone: updating a tenant makes Supavisor terminate its pools,
    // which would cut live client connections on every deploy and every sync.
    const fingerprint = createHmac('sha256', ctx.jwtSecret).update(JSON.stringify(registration)).digest('hex')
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
  if (!config) return { status: 'disabled' }
  if (!isValidTenantSlug(tenant.slug)) return { status: 'error', detail: 'invalid project slug' }
  try {
    const ensured = await ensureSharedPooler(config, deps)
    const dir = sharedPoolerDir(deps)
    const result = await registerOne(tenant, { jwtSecret: ensured.jwtSecret, dir }, deps)
    if (ensured.replaced) {
      console.warn('The shared pooler was recreated; run POST /api/external-db/sync to rejoin the other projects')
    }
    return result
  } catch (error) {
    return describeConfigError(error)
  }
}

/** Remove a project from the pooler (login, then network). Safe when nothing was ever set up. */
export async function unregisterTenantFromPooler(slug: string, deps: PoolerDeps = defaultDeps): Promise<PoolerTenantResult> {
  if (!isValidTenantSlug(slug)) return { status: 'error', detail: 'invalid project slug' }
  try {
    const pooler = await inspect(POOLER_CONTAINER, deps)
    if (!pooler || !pooler.managed) return { status: 'disabled' }
    const dir = sharedPoolerDir(deps)
    // Each step runs whatever the others did: the pooler must always let go of the project's network,
    // or `compose down` cannot remove it and the delete is stuck.
    const problems: string[] = []
    if (pooler.running) {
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
    const leave = await deps.run('docker', ['network', 'disconnect', '-f', `${slug}_default`, POOLER_CONTAINER])
    if (leave.code !== 0 && !/not connected|no such network|not found/i.test(leave.stderr)) {
      problems.push(`could not leave ${slug}_default: ${leave.stderr.trim().slice(0, 160)}`)
    }
    return problems.length > 0 ? { status: 'error', detail: problems.join('; ') } : { status: 'registered' }
  } catch (error) {
    return describeConfigError(error)
  }
}

export interface ExternalDbSyncResult {
  enabled: boolean
  registered: string[]
  unchanged: string[]
  skipped: Array<{ slug: string; detail: string }>
  recreated: boolean
}

/** Re-derive every registration from the stored projects. A tenant that fails is skipped. */
export async function syncExternalDb(
  projects: TenantDatabase[],
  deps: PoolerDeps = defaultDeps
): Promise<ExternalDbSyncResult> {
  const result: ExternalDbSyncResult = { enabled: false, registered: [], unchanged: [], skipped: [], recreated: false }
  const config = loadExternalDbConfig(deps.env)
  if (!config) return result
  result.enabled = true
  const ensured = await ensureSharedPooler(config, deps)
  result.recreated = ensured.recreated
  const dir = sharedPoolerDir(deps)
  for (const project of projects) {
    const outcome = await registerOne(project, { jwtSecret: ensured.jwtSecret, dir }, deps)
    if (outcome.status === 'registered') result.registered.push(project.slug)
    else if (outcome.status === 'unchanged') result.unchanged.push(project.slug)
    else result.skipped.push({ slug: project.slug, detail: outcome.status === 'error' ? outcome.detail : outcome.status })
  }
  return result
}
