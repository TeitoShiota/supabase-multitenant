/**
 * Faithful privileges when the panel restores a dump that carries ACLs (the default full dump).
 *
 * Two things lose privileges on a restore, and both must be handled:
 *
 *  1. `--no-acl` drops every GRANT/REVOKE, so a custom schema (app_private, reporting, ...)
 *     comes back unreadable for `authenticated`, and a function revoked from `anon` is executable
 *     again. The restore therefore replays the dump's ACL entries.
 *  2. pg_dump only writes the grants an object HAS. It never writes "this role has no access".
 *     `--clean` recreates each table, and the target's default privileges (Supabase grants
 *     anon/authenticated/service_role on everything new in `public`) hand out access the source had
 *     revoked: a table that only the owner could read is readable by `anon` afterwards. Measured
 *     live: with the ACL replayed, `anon` still read `public.secrets` and a column privilege that
 *     was never granted.
 *
 * So the restore runs as one SQL script in ONE transaction: remember the target's default
 * privileges, clear them, replay the dump, put them back. ALTER DEFAULT PRIVILEGES is
 * transactional, so a failed restore rolls the defaults back with everything else.
 *
 * A dump without ACL entries (an old partial backup taken with `--no-acl`, or an upload from a
 * tool that wrote none) keeps the old behaviour: the target's defaults grant, which is all those
 * dumps can express.
 */

const ENTRY_TYPE = /^\d+; \d+ \d+ ([A-Z][A-Z ]*[A-Z]) /

/** True when a (filtered) restore list still contains ACL entries for objects it will recreate. */
export function listHasAclEntries(list: string): boolean {
  return list.split('\n').some((line) => {
    const type = ENTRY_TYPE.exec(line)?.[1]
    return type === 'ACL' || type === 'DEFAULT ACL'
  })
}

const OBJECT_KIND = `CASE r.objtype
      WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS'
      WHEN 'T' THEN 'TYPES' WHEN 'n' THEN 'SCHEMAS' END`

const GRANTEE = `CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(r.grantee)) END`

const SCOPE = `quote_ident(pg_get_userbyid(r.creator))
      || CASE WHEN r.ns = 0 THEN '' ELSE ' IN SCHEMA ' || quote_ident((SELECT nspname FROM pg_namespace WHERE oid = r.ns)) END`

/**
 * The script psql runs. `restoreSqlPath` is the SQL pg_restore wrote (`pg_restore -f`), inside the
 * container. The owner's own entries are skipped: removing them would leave the owner without
 * privileges on what it creates.
 */
export function buildRestoreScript(restoreSqlPath: string): string {
  if (!/^\/[A-Za-z0-9._/-]+$/.test(restoreSqlPath)) {
    throw new Error('restore script path is not a plain absolute path')
  }
  return `\\set ON_ERROR_STOP on
BEGIN;
CREATE TEMP TABLE smbt_defacl ON COMMIT DROP AS
  SELECT d.defaclrole AS creator, d.defaclnamespace AS ns, d.defaclobjtype AS objtype,
         a.grantee, a.privilege_type, a.is_grantable
  FROM pg_default_acl d, LATERAL aclexplode(d.defaclacl) a
  WHERE a.grantee <> d.defaclrole AND d.defaclobjtype IN ('r', 'S', 'f', 'T', 'n');
DO $smbt$
DECLARE r record;
BEGIN
  FOR r IN SELECT DISTINCT creator, ns, objtype, grantee FROM smbt_defacl LOOP
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE ' || ${SCOPE}
      || ' REVOKE ALL ON ' || ${OBJECT_KIND} || ' FROM ' || ${GRANTEE};
  END LOOP;
END
$smbt$;
\\i ${restoreSqlPath}
DO $smbt$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT creator, ns, objtype, grantee, is_grantable,
           string_agg(privilege_type, ', ' ORDER BY privilege_type) AS privs
    FROM smbt_defacl GROUP BY creator, ns, objtype, grantee, is_grantable
  LOOP
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE ' || ${SCOPE}
      || ' GRANT ' || r.privs || ' ON ' || ${OBJECT_KIND} || ' TO ' || ${GRANTEE}
      || CASE WHEN r.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
  END LOOP;
END
$smbt$;
COMMIT;
`
}
