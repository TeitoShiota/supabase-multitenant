/**
 * External database access (#164, ADR-0004): the pure half.
 *
 * One shared Supavisor publishes a TLS Postgres endpoint for every project. A client picks its
 * project by *user name* (`postgres.<slug>`), never by host or SNI, so any Postgres client works.
 * This module decides every string that ends up in a connection URL, a `docker run` argument or a
 * Supavisor management request, and refuses anything that could change what those strings mean.
 * It touches no filesystem and no Docker, so each rule below is a unit test.
 *
 * Input classes that are validated here, once, instead of at each call site:
 *   - host names / addresses (URL and certificate subject),
 *   - ports, bind addresses and certificate paths (become `docker run -p` / `-v` arguments),
 *   - tenant slugs and database names (become the Postgres user name and URL path),
 *   - secrets and request text (become a curl config read from stdin).
 */
import { createHmac } from 'node:crypto'

export class ExternalDbConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ExternalDbConfigError'
  }
}

/** What the panel hands to the Connect dialog and to the container runner. */
export interface ExternalDbConfig {
  host: string
  sessionPort: number
  transactionPort: number
  bind: string
  tlsCertPath: string | null
  tlsKeyPath: string | null
  /** True when the panel generates the certificate itself (sslmode=require, not verify-full). */
  selfSigned: boolean
}

const DEFAULT_SESSION_PORT = 5432
const DEFAULT_TRANSACTION_PORT = 6543
const MAX_TLS_PATH = 1024

function ipv4(value: string): boolean {
  const parts = value.split('.')
  return (
    parts.length === 4 &&
    parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)
  )
}

function hostName(value: string): boolean {
  if (value.length === 0 || value.length > 253) return false
  const labels = value.split('.')
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false
  // An all-numeric last label is only ever an IPv4 address (`1.2.3`, `999.1.1.1` are neither).
  if (/^[0-9]+$/.test(labels[labels.length - 1])) return ipv4(value)
  return true
}

function port(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw === '') return fallback
  if (!/^[0-9]{1,5}$/.test(raw)) throw new ExternalDbConfigError(`${name} must be a port number`)
  const n = Number(raw)
  if (n < 1 || n > 65535) throw new ExternalDbConfigError(`${name} must be between 1 and 65535`)
  return n
}

/**
 * A host path that is mounted into the pooler container. `docker run -v a:b:opts` is split on `:`
 * and `,`, and whitespace/newline/NUL would truncate or split the argument, so the accepted
 * alphabet is deliberately small.
 */
function tlsPath(name: string, value: string): string {
  if (
    value.length > MAX_TLS_PATH ||
    !/^\/[A-Za-z0-9._/-]+$/.test(value) ||
    value.split('/').some((segment) => segment === '..')
  ) {
    throw new ExternalDbConfigError(`${name} must be a plain absolute path (letters, digits, . _ - /)`)
  }
  return value
}

/** Read the feature's settings. `null` means the feature is off: nothing is started or published. */
export function loadExternalDbConfig(env: Record<string, string | undefined>): ExternalDbConfig | null {
  const rawHost = env.EXTERNAL_DB_HOST
  if (rawHost === undefined || rawHost.trim() === '') return null

  const host = rawHost.toLowerCase()
  if (!hostName(host)) {
    throw new ExternalDbConfigError('EXTERNAL_DB_HOST must be a host name or IPv4 address, without scheme, port or path')
  }

  const sessionPort = port('EXTERNAL_DB_SESSION_PORT', env.EXTERNAL_DB_SESSION_PORT, DEFAULT_SESSION_PORT)
  const transactionPort = port('EXTERNAL_DB_TRANSACTION_PORT', env.EXTERNAL_DB_TRANSACTION_PORT, DEFAULT_TRANSACTION_PORT)
  if (sessionPort === transactionPort) {
    throw new ExternalDbConfigError('EXTERNAL_DB_SESSION_PORT and EXTERNAL_DB_TRANSACTION_PORT must be different')
  }

  const bind = env.EXTERNAL_DB_BIND === undefined || env.EXTERNAL_DB_BIND === '' ? '0.0.0.0' : env.EXTERNAL_DB_BIND
  if (!ipv4(bind)) throw new ExternalDbConfigError('EXTERNAL_DB_BIND must be an IPv4 address')

  const cert = env.EXTERNAL_DB_TLS_CERT_PATH || undefined
  const key = env.EXTERNAL_DB_TLS_KEY_PATH || undefined
  if ((cert === undefined) !== (key === undefined)) {
    throw new ExternalDbConfigError('EXTERNAL_DB_TLS_CERT_PATH and EXTERNAL_DB_TLS_KEY_PATH must be set both or neither')
  }

  return {
    host,
    sessionPort,
    transactionPort,
    bind,
    tlsCertPath: cert === undefined ? null : tlsPath('EXTERNAL_DB_TLS_CERT_PATH', cert),
    tlsKeyPath: key === undefined ? null : tlsPath('EXTERNAL_DB_TLS_KEY_PATH', key),
    selfSigned: cert === undefined,
  }
}

/**
 * A tenant slug as the panel generates it (`<name>-<timestamp>`, lowercase alphanumerics and `-`).
 * Anything else could change the Postgres user name (`.`), the URL (`@ / : ? #`), or a Docker name.
 * Capped at 60 so `<slug>-db` stays a valid 63-character DNS label.
 */
/** Shown when a slug is refused, so a long project name is not a mystery. */
export const SLUG_RULE = 'Invalid project slug: use 1 to 60 characters, lowercase letters, digits and - only (the project name may be too long)'

export function isValidTenantSlug(slug: unknown): slug is string {
  return typeof slug === 'string' && /^[a-z0-9-]{1,60}$/.test(slug)
}

function requireSlug(slug: unknown): string {
  if (!isValidTenantSlug(slug)) throw new ExternalDbConfigError(SLUG_RULE)
  return slug
}

function requireDatabase(database: unknown): string {
  if (typeof database !== 'string' || !/^[A-Za-z0-9_]{1,63}$/.test(database)) {
    throw new ExternalDbConfigError('Invalid database name')
  }
  return database
}

/**
 * The name of the per-project relay container, which is also the host name the pooler reaches it
 * on. Derived from the slug only, never taken from a caller (see `buildTenantRegistration`).
 */
export function relayHost(slug: string): string {
  return `${requireSlug(slug)}-xr`
}

/** Percent-encode everything that is not an unreserved URI character, including `! * ' ( )`. */
function encodeUserInfo(value: string): string {
  return encodeURIComponent(value).replace(/[!*'()]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
}

export interface ConnectionEndpoint {
  url: string
  host: string
  port: number
}

export interface ConnectionStrings {
  /** `postgres.<slug>`: the user name is what selects the project on the shared pooler. */
  user: string
  database: string
  sslmode: 'require' | 'verify-full'
  /** Plain-language note for the UI about what the sslmode does and does not verify. */
  sslNote: string
  session: ConnectionEndpoint
  transaction: ConnectionEndpoint
  psql: string
}

export const PASSWORD_PLACEHOLDER = '[YOUR-PASSWORD]'

/**
 * Connection strings for one project. The password is a placeholder unless the caller passes the
 * real one (the panel never does: it does not show database passwords).
 */
export function buildConnectionStrings(
  config: ExternalDbConfig,
  slug: string,
  options: { password?: string; database: string }
): ConnectionStrings {
  const safeSlug = requireSlug(slug)
  // No default: a guessed name is the bug this replaces. The caller reads it from the project's
  // database container (`databaseFromContainerEnv`), the one place that name is derived.
  const database = requireDatabase(options.database)
  const user = `postgres.${safeSlug}`
  const sslmode = config.selfSigned ? 'require' : 'verify-full'
  const secret = options.password === undefined ? PASSWORD_PLACEHOLDER : encodeUserInfo(options.password)

  const endpoint = (portNumber: number): ConnectionEndpoint => ({
    url: `postgresql://${user}:${secret}@${config.host}:${portNumber}/${database}?sslmode=${sslmode}`,
    host: config.host,
    port: portNumber,
  })
  const session = endpoint(config.sessionPort)

  return {
    user,
    database,
    sslmode,
    sslNote: config.selfSigned
      ? 'This server presents a self-signed certificate: sslmode=require encrypts the connection but does not check who answers. ' +
        'Ask the operator to install a certificate for this host name to use sslmode=verify-full.'
      : 'The certificate is checked: keep sslmode=verify-full so the connection is both encrypted and verified against this host name.',
    session,
    transaction: endpoint(config.transactionPort),
    psql: `psql "${session.url}"`,
  }
}

/**
 * What the project page shows: `null` when the feature is off, misconfigured, or the slug is not a
 * plain generated one. A page must render for a project whatever the operator typed into the
 * environment, so this never throws.
 */
export function connectionStringsForProject(
  env: Record<string, string | undefined>,
  slug: string,
  database: string
): ConnectionStrings | null {
  try {
    const config = loadExternalDbConfig(env)
    return config ? buildConnectionStrings(config, slug, { database }) : null
  } catch {
    return null
  }
}

/** Per-tenant limits: one tenant cannot take the whole pooler. */
export const TENANT_MAX_CLIENTS = 100
export const TENANT_POOL_SIZE = 10

export interface TenantRegistrationInput {
  slug: string
  dbHost: string
  dbPort: number
  database: string
  password: string
}

export interface PoolerTenantRegistration {
  tenant: {
    external_id: string
    db_host: string
    db_port: number
    db_database: string
    require_user: true
    enforce_ssl: true
    upstream_ssl: false
    default_max_clients: number
    default_pool_size: number
    users: Array<{
      db_user: 'postgres'
      db_password: string
      pool_size: number
      mode_type: 'transaction'
      is_manager: false
    }>
  }
}

/**
 * The body of `PUT /api/tenants/<slug>` on the pooler.
 *
 * Isolation (constitution I): the tenant can only ever point at its OWN relay container
 * (`<slug>-xr`, derived here, never taken from the caller), which forwards to that project's
 * database and nothing else. It accepts one login (`postgres`) whose
 * password is this project's, and refuses plaintext. Another project's credentials fail the
 * password check against this tenant's stored secret.
 */
export function buildTenantRegistration(input: TenantRegistrationInput): PoolerTenantRegistration {
  const slug = requireSlug(input.slug)
  const database = requireDatabase(input.database)
  if (input.dbHost !== relayHost(slug)) {
    throw new ExternalDbConfigError('A tenant may only be registered against its own relay container')
  }
  if (!Number.isInteger(input.dbPort) || input.dbPort < 1 || input.dbPort > 65535) {
    throw new ExternalDbConfigError('Invalid database port')
  }
  if (typeof input.password !== 'string' || input.password.length === 0 || input.password.length > 1024) {
    throw new ExternalDbConfigError('A database password is required')
  }
  if (input.password.includes('\u0000')) throw new ExternalDbConfigError('Invalid database password')

  return {
    tenant: {
      external_id: slug,
      db_host: input.dbHost,
      db_port: input.dbPort,
      db_database: database,
      require_user: true,
      enforce_ssl: true,
      upstream_ssl: false,
      default_max_clients: TENANT_MAX_CLIENTS,
      default_pool_size: TENANT_POOL_SIZE,
      users: [
        {
          db_user: 'postgres',
          db_password: input.password,
          pool_size: TENANT_POOL_SIZE,
          mode_type: 'transaction',
          is_manager: false,
        },
      ],
    },
  }
}

const MIN_JWT_SECRET = 32

/** A short-lived HS256 token for the pooler's management API (`Supavisor.Jwt.authorize`). */
export function signPoolerJwt(secret: string, nowSeconds: number = Math.floor(Date.now() / 1000)): string {
  if (typeof secret !== 'string' || secret.length < MIN_JWT_SECRET) {
    throw new ExternalDbConfigError('The pooler API secret is missing or too short')
  }
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const unsigned = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ iat: nowSeconds, exp: nowSeconds + 60 })}`
  return `${unsigned}.${createHmac('sha256', secret).update(unsigned).digest('base64url')}`
}

const CURL_METHODS = new Set(['GET', 'PUT', 'DELETE'])

function curlQuote(value: string): string {
  return `"${value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')
    .replace(/\v/g, '\\v')}"`
}

/**
 * A curl config file (`curl -K -`, read from stdin) for one management call. The bearer token and
 * the tenant password then never appear in a process list, and every value is validated or escaped
 * so it cannot add a config line (`url =`, `output =`, `next`) of its own.
 */
export function curlConfig(options: { method: string; url: string; bearer: string; body?: string }): string {
  if (!CURL_METHODS.has(options.method)) throw new ExternalDbConfigError('Unsupported method')
  if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/api\/[A-Za-z0-9._/-]*$/.test(options.url)) {
    throw new ExternalDbConfigError('Unsupported pooler URL')
  }
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(options.bearer)) {
    throw new ExternalDbConfigError('Unsupported bearer token')
  }
  if (options.body !== undefined && options.body.includes('\u0000')) {
    throw new ExternalDbConfigError('Invalid request body')
  }

  const lines = [
    `request = ${curlQuote(options.method)}`,
    `url = ${curlQuote(options.url)}`,
    `header = ${curlQuote(`Authorization: Bearer ${options.bearer}`)}`,
    `header = ${curlQuote('Content-Type: application/json')}`,
  ]
  // `data-raw`, not `data`: a body starting with `@` must never be read as a file name.
  if (options.body !== undefined) lines.push(`data-raw = ${curlQuote(options.body)}`)
  return `${lines.join('\n')}\n`
}
