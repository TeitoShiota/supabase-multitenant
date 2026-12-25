import { describe, it, expect } from 'vitest'
import {
  filterRestoreList,
  keepRestoreEntry,
  listingHasEndUsers,
  listingHasStorageObjects,
} from '../src/lib/backup-restore-list'

const LISTING = `;
; Archive created
13; 2615 16458 SCHEMA - auth supabase_admin
16; 2615 2200 SCHEMA - public pg_database_owner
3969; 0 0 COMMENT - SCHEMA public pg_database_owner
3970; 0 0 COMMENT - SCHEMA auth supabase_admin
251; 1259 16759 TABLE auth identities supabase_auth_admin
252; 1259 16760 TABLE auth users supabase_auth_admin
300; 1259 1 TABLE public e2e_items postgres
301; 1259 2 TABLE public auth postgres
4000; 0 16759 TABLE DATA auth identities supabase_auth_admin
4001; 0 16760 TABLE DATA auth users supabase_auth_admin
4002; 0 16761 TABLE DATA auth sessions supabase_auth_admin
4003; 0 16762 TABLE DATA auth refresh_tokens supabase_auth_admin
4004; 0 1 TABLE DATA public e2e_items postgres
4005; 0 1 TABLE DATA public auth postgres
5000; 2606 1 FK CONSTRAINT public e2e_items e2e_items_user_fk postgres
5001; 2606 2 FK CONSTRAINT auth sessions sessions_user_id_fkey supabase_auth_admin
14; 2615 16500 SCHEMA - storage supabase_admin
260; 1259 16770 TABLE storage buckets supabase_storage_admin
261; 1259 16771 TABLE storage objects supabase_storage_admin
4010; 0 16770 TABLE DATA storage buckets supabase_storage_admin
4011; 0 16771 TABLE DATA storage objects supabase_storage_admin
4012; 0 16772 TABLE DATA storage s3_multipart_uploads supabase_storage_admin
`

describe('filterRestoreList', () => {
  const out = filterRestoreList(LISTING).split('\n')

  it('keeps every public TABLE/data/constraint entry, including a public table literally called auth', () => {
    for (const needle of ['TABLE public e2e_items', 'TABLE public auth', 'TABLE DATA public auth', 'FK CONSTRAINT public e2e_items']) {
      expect(out.some((l) => l.includes(needle)), needle).toBe(true)
    }
  })

  it('drops the public SCHEMA object itself — the target keeps its own, already-granted one', () => {
    // Found by the trial-move dry run: replaying it (via --clean) silently wipes the USAGE grants
    // the target's own init gave anon/authenticated/service_role, so every table 403s afterward.
    expect(out.some((l) => /^\d+; \d+ \d+ SCHEMA - public/.test(l))).toBe(false)
    expect(out.some((l) => /COMMENT - SCHEMA public/.test(l))).toBe(false)
  })

  it('keeps only the data of auth.users and auth.identities', () => {
    expect(out.some((l) => l.includes('TABLE DATA auth users'))).toBe(true)
    expect(out.some((l) => l.includes('TABLE DATA auth identities'))).toBe(true)
    expect(out.some((l) => l.includes('TABLE DATA auth sessions'))).toBe(false)
    expect(out.some((l) => l.includes('TABLE DATA auth refresh_tokens'))).toBe(false)
  })

  it('drops all auth DDL: schema, tables, comments, constraints', () => {
    expect(out.some((l) => /SCHEMA - auth/.test(l))).toBe(false)
    expect(out.some((l) => /COMMENT - SCHEMA auth/.test(l))).toBe(false)
    expect(out.some((l) => /^\d+; \d+ \d+ TABLE auth /.test(l))).toBe(false)
    expect(out.some((l) => /FK CONSTRAINT auth/.test(l))).toBe(false)
  })

  it('loads users before identities, which reference them', () => {
    const swapped = filterRestoreList(
      '1; 0 1 TABLE DATA auth identities o\n2; 0 2 TABLE DATA auth users o\n3; 0 3 TABLE DATA public t o\n'
    ).split('\n')
    expect(swapped.findIndex((l) => l.includes('auth users'))).toBeLessThan(
      swapped.findIndex((l) => l.includes('auth identities'))
    )
    expect(swapped.some((l) => l.includes('public t'))).toBe(true)
  })

  it('leaves a dump with no auth/storage entries untouched, aside from the public schema object', () => {
    const old = '2; 1259 1 TABLE public t x\n3; 1259 1 TABLE DATA public t x\n'
    expect(filterRestoreList(old)).toBe(old)
  })

  it('treats comments and blanks as keepable', () => {
    expect(keepRestoreEntry('; Archive created')).toBe(true)
    expect(keepRestoreEntry('')).toBe(true)
  })

  it('keeps only the data of storage.buckets and storage.objects, same pattern as auth', () => {
    expect(out.some((l) => l.includes('TABLE DATA storage buckets'))).toBe(true)
    expect(out.some((l) => l.includes('TABLE DATA storage objects'))).toBe(true)
    expect(out.some((l) => l.includes('TABLE DATA storage s3_multipart_uploads'))).toBe(false)
    expect(out.some((l) => /SCHEMA - storage/.test(l))).toBe(false)
    expect(out.some((l) => /^\d+; \d+ \d+ TABLE storage /.test(l))).toBe(false)
  })

  it('loads storage.buckets before storage.objects, which reference them', () => {
    const swapped = filterRestoreList(
      '1; 0 1 TABLE DATA storage objects o\n2; 0 2 TABLE DATA storage buckets o\n'
    ).split('\n')
    expect(swapped.findIndex((l) => l.includes('storage buckets'))).toBeLessThan(
      swapped.findIndex((l) => l.includes('storage objects'))
    )
  })
})

describe('listingHasEndUsers', () => {
  it('is true only when auth.users data is in the dump', () => {
    expect(listingHasEndUsers(LISTING)).toBe(true)
    expect(listingHasEndUsers('4004; 0 1 TABLE DATA public e2e_items postgres\n')).toBe(false)
  })
})

describe('listingHasStorageObjects', () => {
  it('is true only when storage.objects data is in the dump', () => {
    expect(listingHasStorageObjects(LISTING)).toBe(true)
    expect(listingHasStorageObjects('4004; 0 1 TABLE DATA public e2e_items postgres\n')).toBe(false)
  })
})

describe('a full-database dump fed to the panel restore', () => {
  // Real `pg_restore -l` lines of a full dump of a supabase/postgres 17 tenant (see backup-dump.ts).
  const FULL = `;
; Archive created
22; 2615 16458 SCHEMA - auth supabase_admin
16; 2615 16715 SCHEMA - app_private supabase_admin
17; 2615 16395 SCHEMA - extensions postgres
19; 2615 16604 SCHEMA - vault supabase_admin
20; 2615 16564 SCHEMA - graphql_public supabase_admin
21; 2615 16556 SCHEMA - realtime supabase_admin
24; 2615 16600 SCHEMA - cron supabase_admin
6; 3079 16664 EXTENSION - pg_cron
3652; 0 0 COMMENT - EXTENSION pg_cron
5; 3079 16605 EXTENSION - supabase_vault
3662; 0 0 COMMENT - EXTENSION supabase_vault
2; 3079 16396 EXTENSION - "uuid-ossp"
335; 1255 16511 FUNCTION extensions grant_pg_cron_access() supabase_admin
350; 1255 16662 FUNCTION graphql_public graphql(text, text, jsonb, jsonb) supabase_admin
360; 1259 16669 TABLE app_private t1 supabase_admin
361; 1259 16670 TABLE public p supabase_admin
362; 1259 16671 TABLE realtime messages supabase_admin
363; 1259 16672 TABLE vault secrets supabase_admin
364; 1259 16673 TABLE cron job supabase_admin
3800; 0 16669 TABLE DATA app_private t1 supabase_admin
3801; 0 16670 TABLE DATA public p supabase_admin
3802; 0 16673 TABLE DATA cron job supabase_admin
3803; 0 16672 TABLE DATA vault secrets supabase_admin
3804; 0 16671 TABLE DATA realtime messages supabase_admin
3805; 0 16458 TABLE DATA auth users supabase_auth_admin
3806; 0 16459 TABLE DATA auth audit_log_entries supabase_auth_admin
3900; 3466 17000 EVENT TRIGGER - issue_graphql_placeholder supabase_admin
3901; 6104 17001 PUBLICATION - supabase_realtime postgres
3902; 0 0 ACL app_private TABLE t1 supabase_admin
3903; 0 0 ACL public TABLE p supabase_admin
3904; 0 0 ACL cron TABLE job supabase_admin
3905; 0 0 ACL - SCHEMA vault supabase_admin
3906; 0 0 DEFAULT ACL extensions DEFAULT PRIVILEGES FOR TABLES supabase_admin
`
  const out = filterRestoreList(FULL)
  const has = (re: RegExp) => out.split('\n').some((l) => re.test(l))

  it('keeps the application schemas whole: tables, data and their grants', () => {
    expect(has(/SCHEMA - app_private/)).toBe(true)
    expect(has(/TABLE app_private t1/)).toBe(true)
    expect(has(/TABLE DATA app_private t1/)).toBe(true)
    expect(has(/ACL app_private TABLE t1/)).toBe(true)
    expect(has(/TABLE DATA public p/)).toBe(true)
    expect(has(/ACL public TABLE p/)).toBe(true)
  })

  it('never replays extensions, event triggers or publications: the target has its own', () => {
    expect(has(/ EXTENSION - /)).toBe(false)
    expect(has(/EVENT TRIGGER/)).toBe(false)
    expect(has(/PUBLICATION/)).toBe(false)
  })

  it.each(['extensions', 'vault', 'graphql_public', 'realtime', 'cron'])(
    'drops every object of the platform-owned schema %s (DDL, data and grants)',
    (schema) => {
      expect(has(new RegExp(`SCHEMA - ${schema}\\b`))).toBe(false)
      expect(has(new RegExp(`(TABLE|TABLE DATA|FUNCTION|ACL|DEFAULT ACL) ${schema} `))).toBe(false)
      expect(has(new RegExp(`ACL - SCHEMA ${schema}\\b`))).toBe(false)
    }
  )

  it('still replays auth.users data and nothing else of auth', () => {
    expect(has(/TABLE DATA auth users/)).toBe(true)
    expect(has(/TABLE DATA auth audit_log_entries/)).toBe(false)
    expect(has(/SCHEMA - auth/)).toBe(false)
  })

  it('does not drop a user schema that merely starts with a platform name', () => {
    const user = filterRestoreList(
      '1; 2615 1 SCHEMA - cron_audit o\n2; 1259 2 TABLE cron_audit t o\n3; 0 2 TABLE DATA cron_audit t o\n4; 2615 3 SCHEMA - vault2 o\n'
    )
    expect(user).toContain('SCHEMA - cron_audit')
    expect(user).toContain('TABLE DATA cron_audit t')
    expect(user).toContain('SCHEMA - vault2')
  })
})
