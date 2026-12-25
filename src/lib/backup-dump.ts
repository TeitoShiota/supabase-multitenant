/**
 * What a database backup runs, and what it leaves next to the dump.
 *
 * Pure (no filesystem, no docker), so every argument that reaches `docker exec` is unit tested.
 *
 * A project's database backup is one of two scopes:
 *  - `full` (default): the whole database as `supabase_admin`, owners and grants kept, plus a
 *    roles-only dump (`pg_dumpall --roles-only`, password hashes included) and a sha256 manifest
 *    next to it. This is the dump a disaster restore starts from: it carries every schema the
 *    application created (not only `public`), `auth`, `storage`, `vault`, `cron`, the grants on
 *    them, and the roles those grants point at.
 *  - `partial`: the older behaviour, a named list of schemas dumped without owners or grants.
 *    Kept for callers that ask for `schemas` explicitly (the cloud migration path, #92/#99).
 */

/** Schemas a partial dump covers when none are named. */
export const DEFAULT_SCHEMAS = ['public', 'auth', 'storage']

export type DumpScope = { scope: 'full' } | { scope: 'partial'; schemas: string[] }

export class InvalidBackupOptionsError extends Error {
  readonly status = 400

  constructor(message: string) {
    super(message)
    this.name = 'InvalidBackupOptionsError'
  }
}

const SCHEMA_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/
const DATABASE_NAME = SCHEMA_NAME
const CONTAINER_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const MAX_SCHEMAS = 64

function checkSchemaList(value: unknown): string[] {
  if (!Array.isArray(value)) throw new InvalidBackupOptionsError('schemas must be a list of schema names')
  if (value.length === 0) {
    // pg_dump with no --schema dumps everything: an empty list must never mean "all" by accident.
    throw new InvalidBackupOptionsError('schemas must not be empty (omit it to dump the whole database)')
  }
  if (value.length > MAX_SCHEMAS) {
    throw new InvalidBackupOptionsError(`at most ${MAX_SCHEMAS} schemas can be named`)
  }
  const out: string[] = []
  for (const name of value) {
    if (typeof name !== 'string' || !SCHEMA_NAME.test(name)) {
      throw new InvalidBackupOptionsError(
        'schema names may only contain letters, digits and underscores (max 63, not starting with a digit)'
      )
    }
    if (!out.includes(name)) out.push(name)
  }
  return out
}

/**
 * Decide the scope of a database backup from what a caller sent. Nothing named = the whole
 * database. Naming `schemas` keeps the old partial dump. Anything ambiguous or malformed is
 * refused rather than guessed at.
 */
export function resolveDumpScope(input: { scope?: unknown; schemas?: unknown }): DumpScope {
  const scope = input.scope ?? undefined
  const schemas = input.schemas ?? undefined

  if (scope !== undefined && scope !== 'full' && scope !== 'partial') {
    throw new InvalidBackupOptionsError('scope must be "full" or "partial"')
  }
  if (scope === 'full') {
    if (schemas !== undefined) {
      throw new InvalidBackupOptionsError('scope "full" dumps every schema; remove schemas or use scope "partial"')
    }
    return { scope: 'full' }
  }
  if (schemas !== undefined) return { scope: 'partial', schemas: checkSchemaList(schemas) }
  if (scope === 'partial') return { scope: 'partial', schemas: [...DEFAULT_SCHEMAS] }
  return { scope: 'full' }
}

function checkNames(container: string, database: string): void {
  if (!CONTAINER_NAME.test(container)) throw new Error(`Refusing container name ${JSON.stringify(container)}`)
  if (!DATABASE_NAME.test(database)) throw new Error(`Refusing database name ${JSON.stringify(database)}`)
}

/** Arguments for `docker exec` that stream a custom-format dump of `database` to stdout. */
export function buildDumpArgs(opts: { container: string; database: string; scope: DumpScope }): string[] {
  const { container, database, scope } = opts
  checkNames(container, database)
  if (scope.scope === 'full') {
    // supabase_admin owns the platform schemas and can read all of them; `postgres` cannot read
    // some (vault, pgsodium keys) in every release. Owners and grants stay in the dump.
    return ['exec', '-i', container, 'pg_dump', '-Fc', '-U', 'supabase_admin', '-d', database]
  }
  const schemas = checkSchemaList(scope.schemas)
  return [
    'exec',
    '-i',
    container,
    'pg_dump',
    '-Fc',
    '--no-owner',
    '--no-acl',
    '-U',
    'postgres',
    '-d',
    database,
    ...schemas.map((schema) => `--schema=${schema}`),
  ]
}

/** Arguments for `docker exec` that stream every role (with password hashes) as SQL to stdout. */
export function buildRolesDumpArgs(opts: { container: string; database: string }): string[] {
  checkNames(opts.container, opts.database)
  return [
    'exec',
    '-i',
    opts.container,
    'pg_dumpall',
    '--roles-only',
    '-U',
    'supabase_admin',
    `--database=${opts.database}`,
  ]
}

/** `<dump>.roles.sql`: not a backup of its own (it does not parse as one), so it never lists. */
export function rolesFilePath(dumpPath: string): string {
  return `${dumpPath}.roles.sql`
}

/** `<dump>.sha256`: `sha256sum`-format lines for the dump and its roles file. */
export function manifestFilePath(dumpPath: string): string {
  return `${dumpPath}.sha256`
}

/** Every file a database backup may own besides the dump itself. */
export function sidecarPaths(dumpPath: string): string[] {
  return [rolesFilePath(dumpPath), manifestFilePath(dumpPath)]
}

export interface ManifestEntry {
  sha256: string
  fileName: string
}

const SHA256_HEX = /^[0-9a-f]{64}$/
const MANIFEST_FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

export function formatManifest(entries: ManifestEntry[]): string {
  return entries
    .map(({ sha256, fileName }) => {
      if (!SHA256_HEX.test(sha256)) throw new Error('manifest: not a sha256 digest')
      if (!MANIFEST_FILE_NAME.test(fileName)) throw new Error('manifest: file name must be a plain name')
      return `${sha256}  ${fileName}\n`
    })
    .join('')
}

/** Read a manifest back; lines that are not `<64 hex>  <plain file name>` are ignored. */
export function parseManifest(text: string): ManifestEntry[] {
  const out: ManifestEntry[] = []
  for (const line of text.split('\n')) {
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line)
    if (match && MANIFEST_FILE_NAME.test(match[2])) out.push({ sha256: match[1], fileName: match[2] })
  }
  return out
}
