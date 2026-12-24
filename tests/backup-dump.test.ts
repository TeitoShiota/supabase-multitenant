import { describe, expect, it } from 'vitest'
import {
  DEFAULT_SCHEMAS,
  InvalidBackupOptionsError,
  buildDumpArgs,
  buildRolesDumpArgs,
  resolveDumpScope,
  rolesFilePath,
  manifestFilePath,
  formatManifest,
  parseManifest,
} from '../src/lib/backup-dump'

describe('resolveDumpScope', () => {
  it('defaults to a full-database dump', () => {
    expect(resolveDumpScope({})).toEqual({ scope: 'full' })
    expect(resolveDumpScope({ schemas: undefined, scope: undefined })).toEqual({ scope: 'full' })
    expect(resolveDumpScope({ schemas: null })).toEqual({ scope: 'full' })
  })

  it('keeps the old partial mode when schemas are named (existing API callers)', () => {
    expect(resolveDumpScope({ schemas: ['public', 'auth'] })).toEqual({
      scope: 'partial',
      schemas: ['public', 'auth'],
    })
  })

  it('partial without schemas dumps the old default set', () => {
    expect(resolveDumpScope({ scope: 'partial' })).toEqual({
      scope: 'partial',
      schemas: [...DEFAULT_SCHEMAS],
    })
    expect(DEFAULT_SCHEMAS).toEqual(['public', 'auth', 'storage'])
  })

  it('accepts an explicit full scope', () => {
    expect(resolveDumpScope({ scope: 'full' })).toEqual({ scope: 'full' })
  })

  it('refuses full together with a schema list: it is ambiguous, not silently one of them', () => {
    expect(() => resolveDumpScope({ scope: 'full', schemas: ['public'] })).toThrow(
      InvalidBackupOptionsError
    )
  })

  it('refuses an empty schema list: pg_dump with no --schema dumps everything', () => {
    expect(() => resolveDumpScope({ schemas: [] })).toThrow(InvalidBackupOptionsError)
  })

  it.each([
    ['a string, not a list', 'public'],
    ['an object', { 0: 'public' }],
    ['a number', 7],
    ['a list with a non-string', ['public', 3]],
    ['a list with null', ['public', null]],
    ['a nested list', [['public']]],
  ])('refuses schemas that are %s', (_name, schemas) => {
    expect(() => resolveDumpScope({ schemas })).toThrow(InvalidBackupOptionsError)
  })

  it.each([
    ['unknown scope', 'everything'],
    ['wrong type', 1],
    ['empty string', ''],
    ['case variant', 'FULL'],
    ['null byte', 'full\0'],
  ])('refuses a scope that is %s', (_name, scope) => {
    expect(() => resolveDumpScope({ scope })).toThrow(InvalidBackupOptionsError)
  })

  it.each([
    '--all',
    '-x',
    'public; drop schema auth',
    'a b',
    'a\nb',
    'a\0b',
    'pub"lic',
    "o'brien",
    '',
    '1abc',
    'a'.repeat(64),
    '../etc',
    'ÆØÅ',
  ])('refuses the schema name %j', (name) => {
    expect(() => resolveDumpScope({ schemas: ['public', name] })).toThrow(InvalidBackupOptionsError)
  })

  it('accepts schema names an application database really has', () => {
    const names = ['app_private', 'app_hidden', 'reporting', 'report_contract', 'cron', 'vault', '_realtime']
    expect(resolveDumpScope({ schemas: names })).toEqual({ scope: 'partial', schemas: names })
  })

  it('drops duplicate schema names, keeping order', () => {
    expect(resolveDumpScope({ schemas: ['public', 'auth', 'public'] })).toEqual({
      scope: 'partial',
      schemas: ['public', 'auth'],
    })
  })

  it('refuses an absurd number of schemas', () => {
    const many = Array.from({ length: 200 }, (_, i) => `s${i}`)
    expect(() => resolveDumpScope({ schemas: many })).toThrow(InvalidBackupOptionsError)
  })

  it('carries HTTP status 400', () => {
    try {
      resolveDumpScope({ scope: 'x' })
    } catch (error) {
      expect((error as InvalidBackupOptionsError).status).toBe(400)
    }
  })
})

describe('buildDumpArgs', () => {
  it('full: dumps the whole database as supabase_admin, keeping owners and grants', () => {
    expect(buildDumpArgs({ container: 'acme-db', database: 'supabase_multitenant', scope: { scope: 'full' } })).toEqual([
      'exec',
      '-i',
      'acme-db',
      'pg_dump',
      '-Fc',
      '-U',
      'supabase_admin',
      '-d',
      'supabase_multitenant',
    ])
  })

  it('full: has no --schema filter and no --no-owner/--no-acl (the whole point)', () => {
    const args = buildDumpArgs({ container: 'p-db', database: 'postgres', scope: { scope: 'full' } })
    expect(args.some((a) => a.startsWith('--schema'))).toBe(false)
    expect(args).not.toContain('--no-owner')
    expect(args).not.toContain('--no-acl')
  })

  it('partial: is byte-for-byte what the panel always ran', () => {
    expect(
      buildDumpArgs({
        container: 'p-db',
        database: 'postgres',
        scope: { scope: 'partial', schemas: ['public', 'auth', 'storage'] },
      })
    ).toEqual([
      'exec',
      '-i',
      'p-db',
      'pg_dump',
      '-Fc',
      '--no-owner',
      '--no-acl',
      '-U',
      'postgres',
      '-d',
      'postgres',
      '--schema=public',
      '--schema=auth',
      '--schema=storage',
    ])
  })

  it.each(['-evil-db', '--rm', 'a b', 'a;b', '', 'a\nb', 'a\0b', 'x'.repeat(200)])(
    'refuses the container name %j (docker would read a leading - as a flag)',
    (container) => {
      expect(() => buildDumpArgs({ container, database: 'postgres', scope: { scope: 'full' } })).toThrow()
    }
  )

  it.each(['', 'a b', 'a-b', '-d', 'a;b', 'a"b', 'a\0b', 'æ', 'x'.repeat(64)])(
    'refuses the database name %j',
    (database) => {
      expect(() => buildDumpArgs({ container: 'p-db', database, scope: { scope: 'full' } })).toThrow()
    }
  )

  it('re-validates schema names even when the scope object was not built by resolveDumpScope', () => {
    expect(() =>
      buildDumpArgs({
        container: 'p-db',
        database: 'postgres',
        scope: { scope: 'partial', schemas: ['--exclude-schema=auth'] },
      })
    ).toThrow(InvalidBackupOptionsError)
  })
})

describe('buildRolesDumpArgs', () => {
  it('dumps every role with its password hash, connecting through the tenant database', () => {
    expect(buildRolesDumpArgs({ container: 'acme-db', database: 'supabase_multitenant' })).toEqual([
      'exec',
      '-i',
      'acme-db',
      'pg_dumpall',
      '--roles-only',
      '-U',
      'supabase_admin',
      '--database=supabase_multitenant',
    ])
  })

  it('refuses hostile names', () => {
    expect(() => buildRolesDumpArgs({ container: '-x', database: 'postgres' })).toThrow()
    expect(() => buildRolesDumpArgs({ container: 'p-db', database: 'a b' })).toThrow()
  })
})

describe('sidecar files', () => {
  it('sit next to the dump, with names that never parse as a backup of their own', () => {
    expect(rolesFilePath('/b/p/p_database_20261224T120000Z.dump')).toBe(
      '/b/p/p_database_20261224T120000Z.dump.roles.sql'
    )
    expect(manifestFilePath('/b/p/p_database_20261224T120000Z.dump')).toBe(
      '/b/p/p_database_20261224T120000Z.dump.sha256'
    )
  })

  it('round-trips a manifest in sha256sum format', () => {
    const a = 'a'.repeat(64)
    const b = 'b'.repeat(64)
    const text = formatManifest([
      { sha256: a, fileName: 'x.dump' },
      { sha256: b, fileName: 'x.dump.roles.sql' },
    ])
    expect(text).toBe(`${a}  x.dump\n${b}  x.dump.roles.sql\n`)
    expect(parseManifest(text)).toEqual([
      { sha256: a, fileName: 'x.dump' },
      { sha256: b, fileName: 'x.dump.roles.sql' },
    ])
  })

  it('refuses a file name that would put a path or a newline into the manifest', () => {
    const h = 'a'.repeat(64)
    expect(() => formatManifest([{ sha256: h, fileName: '../x.dump' }])).toThrow()
    expect(() => formatManifest([{ sha256: h, fileName: 'a\nb' }])).toThrow()
    expect(() => formatManifest([{ sha256: 'zz', fileName: 'x.dump' }])).toThrow()
  })

  it('parseManifest skips junk lines instead of trusting them', () => {
    expect(parseManifest('garbage\n\n' + 'a'.repeat(64) + '  ../../etc/passwd\n')).toEqual([])
  })
})
