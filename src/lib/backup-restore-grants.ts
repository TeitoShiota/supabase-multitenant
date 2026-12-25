/**
 * The SQL script a panel restore runs: everything in ONE transaction, so a restore that fails
 * changes nothing.
 *
 * What goes into that transaction, in order:
 *
 *  1. Role stubs. Roles are cluster-wide and a dump never carries them, so a dump that grants to
 *     `app_reader` (or has a policy `TO app_reader`) cannot be replayed into a project whose cluster
 *     lacks that role. The roles file kept next to a full backup names them; each role missing from
 *     the target is created as a bare NOLOGIN role (no password, no attributes: all a GRANT needs,
 *     and never more privilege than the backup's role had).
 *  2. The wipe of the end users and storage rows the backup replaces. It used to run as separate,
 *     committed psql calls BEFORE the replay, so any replay failure lost the users for good.
 *  3. Default privileges (only for a dump that carries ACL entries, see below).
 *  4. The replay (`pg_restore -f` output, included with `\i`).
 *
 * Two things lose privileges on a restore of a dump with ACL entries, and both are handled:
 *
 *  - `--no-acl` drops every GRANT/REVOKE, so a custom schema comes back unreadable for
 *    `authenticated`, and a function revoked from `anon` is executable again. The restore therefore
 *    replays the dump's ACL entries.
 *  - pg_dump only writes the grants an object HAS, never "this role has no access". `--clean`
 *    recreates each table and the target's default privileges (Supabase grants anon/authenticated/
 *    service_role on everything new in `public`) hand out access the source had revoked. So the
 *    target's default privileges are saved by NAME (a schema's OID dies with `--clean`) and cleared
 *    before the replay. Afterwards they are put back only where the dump has nothing to say: the
 *    dump's own DEFAULT ACL entries win for every schema the replay recreates and for every
 *    (creator, schema, object type) it wrote entries for. The target's defaults stay only for the
 *    platform schemas the restore never touches.
 *
 * A dump without ACL entries (an old partial backup taken with `--no-acl`, or an upload from a tool
 * that wrote none) keeps the old behaviour for privileges: the target's defaults grant, which is all
 * those dumps can express. It still runs through this script, so its wipe is transactional too.
 */

const ENTRY_TYPE = /^\d+; \d+ \d+ ([A-Z][A-Z ]*[A-Z]) /
const ENTRY_SCHEMA = /^\d+; \d+ \d+ ([A-Z][A-Z ]*[A-Z]) (\S+) ?(.*)$/

/** True when a (filtered) restore list still contains ACL entries for objects it will recreate. */
export function listHasAclEntries(list: string): boolean {
  return list.split('\n').some((line) => {
    const type = ENTRY_TYPE.exec(line)?.[1]
    return type === 'ACL' || type === 'DEFAULT ACL'
  })
}

/** A role or schema name that is safe to put between single quotes in the script. */
const SAFE_NAME = /^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/

const MAX_NAMES = 500

/**
 * Schemas the (filtered) restore list recreates: the dump is the authority for their default
 * privileges. `public` is always included (always in a dump, though its SCHEMA entry is filtered
 * out). Names that are not plain identifiers are left out; those keys then fall back to "the dump
 * wrote entries for this (creator, schema, type)" in the script.
 */
export function coveredSchemas(list: string): string[] {
  const found = new Set<string>(['public'])
  for (const line of list.split('\n')) {
    const m = ENTRY_SCHEMA.exec(line)
    if (!m) continue
    const [, type, schema, rest] = m
    const name = schema === '-' && type === 'SCHEMA' ? rest.split(' ')[0] : schema
    if (name && name !== '-' && SAFE_NAME.test(name)) found.add(name)
    if (found.size >= MAX_NAMES) break
  }
  return [...found]
}

/**
 * Role names a full backup's roles file (`pg_dumpall --roles-only`) defines. Only plain identifiers
 * come back; anything else is not created and the replay then fails with "role does not exist",
 * which {@link explainRestoreFailure} turns into an instruction. `pg_*` names are reserved by
 * Postgres.
 */
export function parseRoleNames(rolesSql: string): string[] {
  const names = new Set<string>()
  for (const line of rolesSql.split('\n')) {
    const m = /^CREATE ROLE (.+);\s*$/.exec(line)
    if (!m) continue
    let name = m[1]
    if (name.length >= 2 && name.startsWith('"') && name.endsWith('"')) {
      name = name.slice(1, -1).replace(/""/g, '"')
    }
    if (!SAFE_NAME.test(name) || /^pg_/i.test(name)) continue
    names.add(name)
    if (names.size >= MAX_NAMES) break
  }
  return [...names]
}

/**
 * A restore failure the person can act on, instead of a psql line number.
 *
 * "Nothing was changed" is only true when the script ran in ONE transaction. psql warns when a
 * statement of the replay ended it (`there is already a transaction in progress` after a BEGIN,
 * `there is no transaction in progress` after a COMMIT); then earlier steps may be committed and
 * the message must not promise otherwise.
 */
export function explainRestoreFailure(stderr: string, slug: string): string {
  const tail = stderr.slice(-600)
  const broken = /there is (already a|no) transaction in progress/i.test(stderr)
  const outcome = broken
    ? 'The restore may be partly applied: check the project before using it.'
    : 'Nothing was changed.'
  const missing = /role "([^"\n]{1,80})" does not exist/.exec(stderr)
  if (missing) {
    return (
      `pg_restore failed for ${slug}: the backup refers to the database role "${missing[1]}", which ${slug} ` +
      `does not have, and the backup has no roles file that defines it. ${outcome} Create the role ` +
      `in ${slug} and restore again. (${tail})`
    )
  }
  return `pg_restore failed for ${slug}: ${tail} (${outcome.toLowerCase()})`
}

const OBJECT_KIND = `CASE r.objtype
      WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS'
      WHEN 'T' THEN 'TYPES' WHEN 'n' THEN 'SCHEMAS' END`

const GRANTEE = `CASE WHEN r.grantee IS NULL THEN 'PUBLIC' ELSE quote_ident(r.grantee) END`

const SCOPE = `quote_ident(r.creator)
      || CASE WHEN r.ns IS NULL THEN '' ELSE ' IN SCHEMA ' || quote_ident(r.ns) END`

export interface RestoreScriptOptions {
  /** The dump carries ACL entries: save, clear and put back default privileges around the replay. Default true. */
  acl?: boolean
  /** Replace the end users (auth.users, auth.identities) with the backup's. */
  wipeUsers?: boolean
  /** Replace the storage rows (storage.buckets, storage.objects) with the backup's. */
  wipeStorage?: boolean
  /** Roles the dump may need; each one missing from the cluster is created as a bare NOLOGIN role. */
  roles?: string[]
  /** Schemas the replay recreates; see {@link coveredSchemas}. */
  coveredSchemas?: string[]
}

/**
 * A list of names as a SQL expression. The names come from the backup (restore list, roles file)
 * and a name may hold `$` (legal in Postgres), so a literal inside a `DO $tag$ ... $tag$` block is
 * safe only while no name contains `$tag$`. {@link pickDollarTag} guarantees that; the identifier
 * check (no quotes, no whitespace, no backslash) is the second line.
 */
function textArray(names: string[], what: string): string {
  for (const n of names) {
    if (!SAFE_NAME.test(n)) throw new Error(`${what} name is not a plain identifier`)
  }
  return names.length === 0 ? 'ARRAY[]::text[]' : `ARRAY[${names.map((n) => `'${n}'`).join(', ')}]::text[]`
}

/**
 * A dollar-quote tag that occurs in no name at all, so no name can contain `$tag$` (nor build it
 * together with the quotes around it). `smbt` unless a name holds that text.
 */
export function pickDollarTag(names: string[]): string {
  for (let i = 0; i < 1000; i++) {
    const tag = i === 0 ? 'smbt' : `smbt${i}`
    if (!names.some((n) => n.includes(tag))) return tag
  }
  throw new Error('no free dollar-quote tag')
}

/**
 * Shell (run with `bash -c`, positional args: restore list, dump, output SQL) that renders the
 * replay SQL so it can be included in the script's own transaction.
 *
 * `pg_restore --single-transaction -f` writes ONE `BEGIN;` in its header and ONE `COMMIT;` as the
 * last statement, and nothing per large object. (Without --single-transaction it writes a
 * BEGIN/COMMIT around every large object: the first COMMIT committed the role stubs and the wipe
 * of the script, so a failed restore was half applied.) Both lines are dropped while streaming,
 * so there is no second copy of a multi-GB file. The BEGIN is only looked for in the first 100
 * lines and the COMMIT only counts when nothing but blank lines and comments follows it, so a row
 * that reads `COMMIT;` inside COPY data is left alone (COPY blocks are tracked, so data is never
 * judged as SQL). Outside COPY data an ALLOWLIST applies to psql meta-commands: only
 * `\\restrict`/`\\unrestrict` (what pg_restore 17.6+ writes) pass; anything else (`\\connect`, `\\!`,
 * `\\i`, `\\o`, ...) is refused. A render without the single-transaction shape is refused too: exit 3
 * and nothing is replayed.
 */
export const RENDER_REPLAY_SH = `set -o pipefail
list="$1"; dump="$2"; out="$3"; shift 3
pg_restore --no-owner "$@" --clean --if-exists --single-transaction -L "$list" -f - "$dump" | awk '
  function refuse(why) { print "smbt: " why > "/dev/stderr"; exit 3 }
  inCopy { if ($0 == "\\\\.") inCopy = 0; print; next }
  /^\\\\/ && $0 !~ /^\\\\(restrict|unrestrict) [A-Za-z0-9]+$/ { refuse("the restore SQL holds a psql meta-command") }
  !seenBegin && NR <= 100 && $0 == "BEGIN;" { seenBegin = 1; next }
  held {
    if ($0 ~ /^[ \\t]*$/ || $0 ~ /^--/ || $0 ~ /^\\\\unrestrict /) { buf[++nb] = $0; next }
    print "COMMIT;"; for (i = 1; i <= nb; i++) print buf[i]; nb = 0; held = 0
  }
  $0 == "COMMIT;" { held = 1; nb = 0; next }
  /^COPY .* FROM stdin;$/ { inCopy = 1 }
  { print }
  END {
    if (!seenBegin || !held) refuse("the restore SQL has no single transaction")
    for (i = 1; i <= nb; i++) print buf[i]
  }' > "$out"
`

/**
 * The script psql runs. `restoreSqlPath` is the SQL pg_restore wrote (`pg_restore -f`), inside the
 * container. The owner's own default entries are skipped: removing them would leave the owner
 * without privileges on what it creates.
 */
export function buildRestoreScript(restoreSqlPath: string, options: RestoreScriptOptions = {}): string {
  if (!/^\/[A-Za-z0-9._/-]+$/.test(restoreSqlPath)) {
    throw new Error('restore script path is not a plain absolute path')
  }
  const acl = options.acl ?? true
  const parts: string[] = ['\\set ON_ERROR_STOP on', 'BEGIN;']
  const tag = pickDollarTag([...(options.roles ?? []), ...(options.coveredSchemas ?? [])])

  const roles = options.roles ?? []
  if (roles.length > 0) {
    parts.push(`DO $${tag}$
DECLARE n text;
BEGIN
  FOREACH n IN ARRAY ${textArray(roles, 'role')} LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = n) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', n);
    END IF;
  END LOOP;
END
$${tag}$;`)
  }
  if (options.wipeUsers) parts.push('TRUNCATE auth.users, auth.identities CASCADE;')
  if (options.wipeStorage) parts.push('TRUNCATE storage.buckets, storage.objects CASCADE;')

  if (acl) {
    parts.push(`CREATE TEMP TABLE smbt_defacl ON COMMIT DROP AS
  SELECT pg_get_userbyid(d.defaclrole) AS creator,
         (SELECT n.nspname FROM pg_namespace n WHERE n.oid = d.defaclnamespace) AS ns,
         d.defaclobjtype AS objtype,
         CASE WHEN a.grantee = 0 THEN NULL ELSE pg_get_userbyid(a.grantee) END AS grantee,
         a.privilege_type, a.is_grantable
  FROM pg_default_acl d, LATERAL aclexplode(d.defaclacl) a
  WHERE a.grantee <> d.defaclrole AND d.defaclobjtype IN ('r', 'S', 'f', 'T', 'n');
DO $${tag}$
DECLARE r record;
BEGIN
  FOR r IN SELECT DISTINCT creator, ns, objtype, grantee FROM smbt_defacl LOOP
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE ' || ${SCOPE}
      || ' REVOKE ALL ON ' || ${OBJECT_KIND} || ' FROM ' || ${GRANTEE};
  END LOOP;
END
$${tag}$;`)
  }

  parts.push(`\\i ${restoreSqlPath}`)

  if (acl) {
    parts.push(`DO $${tag}$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT s.creator, s.ns, s.objtype, s.grantee, s.is_grantable,
           string_agg(s.privilege_type, ', ' ORDER BY s.privilege_type) AS privs
    FROM smbt_defacl s
    WHERE (s.ns IS NULL OR EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname = s.ns))
      AND NOT coalesce(s.ns = ANY (${textArray(options.coveredSchemas ?? [], 'schema')}), false)
      AND NOT EXISTS (
        SELECT 1 FROM pg_default_acl d, LATERAL aclexplode(d.defaclacl) a
        WHERE d.defaclrole = (SELECT o.oid FROM pg_roles o WHERE o.rolname = s.creator)
          AND d.defaclnamespace = coalesce((SELECT n.oid FROM pg_namespace n WHERE n.nspname = s.ns), 0)
          AND d.defaclobjtype = s.objtype
          AND a.grantee <> d.defaclrole)
    GROUP BY s.creator, s.ns, s.objtype, s.grantee, s.is_grantable
  LOOP
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE ' || ${SCOPE}
      || ' GRANT ' || r.privs || ' ON ' || ${OBJECT_KIND} || ' TO ' || ${GRANTEE}
      || CASE WHEN r.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
  END LOOP;
END
$${tag}$;`)
  }

  parts.push('COMMIT;')
  return parts.join('\n') + '\n'
}
