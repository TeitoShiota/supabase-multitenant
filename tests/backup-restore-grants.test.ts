import { describe, expect, it } from 'vitest'
import { buildRestoreScript, listHasAclEntries } from '@/lib/backup-restore-grants'
import { filterRestoreList } from '@/lib/backup-restore-list'

const LISTING_WITH_ACL = [
  ';',
  '3673; 0 0 ACL - SCHEMA app_private supabase_admin',
  '3700; 0 0 ACL public TABLE secrets supabase_admin',
  '3701; 0 0 ACL reporting FUNCTION calc() supabase_admin',
  '3702; 0 0 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES supabase_admin',
  '210; 1259 16400 TABLE public p supabase_admin',
].join('\n')

describe('listHasAclEntries (decides whether a restore replays privileges)', () => {
  it('is true for ACL and DEFAULT ACL entries of objects the restore keeps', () => {
    expect(listHasAclEntries('3700; 0 0 ACL public TABLE secrets supabase_admin')).toBe(true)
    expect(listHasAclEntries('3702; 0 0 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES x')).toBe(true)
  })

  it('is false for a dump written with --no-acl (older partial backups, uploads)', () => {
    expect(listHasAclEntries(';\n210; 1259 16400 TABLE public p supabase_admin\n')).toBe(false)
    expect(listHasAclEntries('')).toBe(false)
  })

  it('is false when the only ACL entries belong to platform schemas the restore never replays', () => {
    const only = [
      '3670; 0 0 ACL - SCHEMA auth supabase_admin',
      '3683; 0 0 ACL auth FUNCTION email() supabase_auth_admin',
      '3678; 0 0 ACL - SCHEMA vault supabase_admin',
      '210; 1259 16400 TABLE public p supabase_admin',
    ].join('\n')
    expect(listHasAclEntries(filterRestoreList(only))).toBe(false)
  })

  it('keeps the app schemas ACL entries through the filter', () => {
    const kept = filterRestoreList(LISTING_WITH_ACL)
    expect(kept).toContain('ACL public TABLE secrets')
    expect(kept).toContain('ACL reporting FUNCTION calc()')
    expect(kept).toContain('ACL - SCHEMA app_private')
    expect(listHasAclEntries(kept)).toBe(true)
  })
})

describe('buildRestoreScript (privileges after --clean)', () => {
  const script = buildRestoreScript('/tmp/smbt-restore.sql')

  it('runs the whole restore in one transaction that stops at the first error', () => {
    expect(script.startsWith('\\set ON_ERROR_STOP on\nBEGIN;')).toBe(true)
    expect(script.trimEnd().endsWith('COMMIT;')).toBe(true)
    expect(script.match(/\bBEGIN;/g)).toHaveLength(1)
    expect(script.match(/\bCOMMIT;/g)).toHaveLength(1)
  })

  it('clears the target default privileges BEFORE the dump is replayed and puts them back AFTER', () => {
    const revoke = script.indexOf('REVOKE ALL ON')
    const replay = script.indexOf('\\i /tmp/smbt-restore.sql')
    const regrant = script.indexOf("' GRANT '")
    expect(revoke).toBeGreaterThan(-1)
    expect(revoke).toBeLessThan(replay)
    expect(replay).toBeLessThan(regrant)
  })

  it('remembers the defaults in a temp table that cannot outlive the transaction', () => {
    expect(script).toContain('CREATE TEMP TABLE smbt_defacl ON COMMIT DROP')
  })

  it('never removes the owner\'s own default entries (a role keeps access to what it creates)', () => {
    expect(script).toContain('a.grantee <> d.defaclrole')
  })

  it('quotes every role and schema it interpolates (no identifier injection through role names)', () => {
    expect(script).toContain('quote_ident(pg_get_userbyid(r.creator))')
    expect(script).toContain('quote_ident(pg_get_userbyid(r.grantee))')
    expect(script).toContain('quote_ident((SELECT nspname FROM pg_namespace')
  })

  it('handles tables, sequences, functions, types and schemas', () => {
    for (const kind of ['TABLES', 'SEQUENCES', 'FUNCTIONS', 'TYPES', 'SCHEMAS']) expect(script).toContain(`'${kind}'`)
  })

  it.each(['', 'relative.sql', '/tmp/a b.sql', '/tmp/a;b.sql', "/tmp/a'b.sql", '/tmp/a\nb.sql', '/tmp/$(x).sql', '-f'])(
    'refuses a script path that is not a plain absolute path: %j',
    (p) => {
      expect(() => buildRestoreScript(p)).toThrow(/plain absolute path/)
    }
  )
})
