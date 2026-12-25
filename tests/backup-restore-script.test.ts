import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  buildRestoreScript,
  coveredSchemas,
  explainRestoreFailure,
  parseRoleNames,
} from '@/lib/backup-restore-grants'

vi.mock('@/lib/db', () => ({ prisma: {} }))

// The restore script is ONE transaction. State x step table (class: a step that changes the target
// must not be committed before a later step can fail):
//   step                      | inside BEGIN..COMMIT | before the replay | rolled back on a replay failure
//   role stubs                | yes                  | yes               | yes (CREATE ROLE is transactional)
//   wipe auth / storage rows  | yes                  | yes               | yes
//   clear default privileges  | yes                  | yes               | yes
//   replay (\i)               | yes                  | -                 | -
//   put defaults back         | yes                  | after             | yes

const PATH = '/tmp/smbt-restore.sql'
const idx = (script: string, needle: string) => script.indexOf(needle)

describe('buildRestoreScript: one transaction, wipe and role stubs inside it', () => {
  const full = buildRestoreScript(PATH, {
    acl: true,
    wipeUsers: true,
    wipeStorage: true,
    roles: ['app_reader', 'app_owner'],
    coveredSchemas: ['public', 'app'],
  })

  it('has exactly one BEGIN and one COMMIT, and every mutation sits between them', () => {
    expect(full.match(/^BEGIN;$/gm)).toHaveLength(1)
    expect(full.match(/^COMMIT;$/gm)).toHaveLength(1)
    const begin = idx(full, 'BEGIN;')
    const commit = idx(full, 'COMMIT;')
    for (const needle of ['CREATE ROLE', 'TRUNCATE auth.users', 'TRUNCATE storage.buckets', `\\i ${PATH}`, 'ALTER DEFAULT PRIVILEGES']) {
      expect(idx(full, needle), needle).toBeGreaterThan(begin)
      expect(idx(full, needle), needle).toBeLessThan(commit)
    }
    expect(full.startsWith('\\set ON_ERROR_STOP on\nBEGIN;')).toBe(true)
  })

  it('orders role stubs, then the wipe, then the replay', () => {
    const roles = idx(full, 'CREATE ROLE')
    const users = idx(full, 'TRUNCATE auth.users')
    const storage = idx(full, 'TRUNCATE storage.buckets')
    const replay = idx(full, `\\i ${PATH}`)
    expect(roles).toBeLessThan(users)
    expect(users).toBeLessThan(replay)
    expect(storage).toBeLessThan(replay)
  })

  it('saves the target defaults by NAME, never by schema oid (--clean recreates the schema)', () => {
    expect(full).toContain('AS ns')
    expect(full).not.toMatch(/defaclnamespace AS ns/)
    expect(full).toContain('nspname FROM pg_namespace n WHERE n.oid = d.defaclnamespace')
  })

  it('puts a target default back only where the dump wrote none and the schema was not recreated', () => {
    expect(full).toContain("ARRAY['public', 'app']::text[]")
    expect(full).toContain('NOT coalesce(s.ns = ANY')
    expect(full).toMatch(/NOT EXISTS \(\s+SELECT 1 FROM pg_default_acl d/)
  })

  it('the wipe is absent when the backup has no end users / storage rows', () => {
    const s = buildRestoreScript(PATH, { acl: true })
    expect(s).not.toContain('TRUNCATE')
    expect(s).not.toContain('CREATE ROLE')
  })

  it('a dump without ACL entries gets the same transaction but no default-privilege handling', () => {
    const s = buildRestoreScript(PATH, { acl: false, wipeUsers: true })
    expect(s).toContain('TRUNCATE auth.users')
    expect(s).toContain(`\\i ${PATH}`)
    expect(s).not.toContain('smbt_defacl')
    expect(s).not.toContain('ALTER DEFAULT PRIVILEGES')
  })

  it.each([
    ["x'; DROP SCHEMA public CASCADE; --"],
    ['has space'],
    ['semi;colon'],
    ['new\nline'],
    ['a'.repeat(64)],
    [''],
    ['1leading_digit'],
    ['ünï'],
  ])('refuses a role or schema name that is not a plain identifier: %j', (name) => {
    expect(() => buildRestoreScript(PATH, { roles: [name] })).toThrow(/plain identifier/)
    expect(() => buildRestoreScript(PATH, { coveredSchemas: [name] })).toThrow(/plain identifier/)
  })
})

describe('parseRoleNames (the roles file a full backup keeps)', () => {
  it('reads plain role names and skips everything that is not a plain CREATE ROLE line', () => {
    const sql = [
      '--',
      'CREATE ROLE app_reader;',
      "ALTER ROLE app_reader WITH NOSUPERUSER LOGIN PASSWORD 'SCRAM-SHA-256$4096:x$y:z';",
      'CREATE ROLE "Mixed-Case";',
      'CREATE ROLE pg_monitor;',
      'CREATE ROLE "x\'; DROP SCHEMA public; --";',
      'CREATE ROLE "bad name";',
      "COMMENT ON ROLE app_reader IS 'CREATE ROLE evil;';",
    ].join('\n')
    expect(parseRoleNames(sql)).toEqual(['app_reader', 'Mixed-Case'])
  })

  it('never returns a password, an attribute or anything but names', () => {
    const names = parseRoleNames("CREATE ROLE r1;\nALTER ROLE r1 WITH LOGIN PASSWORD 'secret-hash';\n")
    expect(names).toEqual(['r1'])
    expect(JSON.stringify(names)).not.toContain('secret')
  })

  it('bounds the number of names and tolerates empty or huge input', () => {
    expect(parseRoleNames('')).toEqual([])
    const many = Array.from({ length: 5000 }, (_, i) => `CREATE ROLE r${i};`).join('\n')
    expect(parseRoleNames(many).length).toBeLessThanOrEqual(500)
  })
})

describe('coveredSchemas (which schemas the replay recreates)', () => {
  it('always has public, and takes schemas from schema entries and object entries', () => {
    const list = [
      ';',
      '16; 2615 16715 SCHEMA - app supabase_admin',
      '360; 1259 16669 TABLE reporting t1 supabase_admin',
      '3800; 0 16669 TABLE DATA reporting t1 supabase_admin',
    ].join('\n')
    expect(coveredSchemas(list).sort()).toEqual(['app', 'public', 'reporting'])
    expect(coveredSchemas('')).toEqual(['public'])
  })

  it('leaves out names that are not plain identifiers instead of quoting them into SQL', () => {
    const list = "16; 2615 1 SCHEMA - x';drop supabase_admin\n360; 1259 2 TABLE a;b t supabase_admin"
    expect(coveredSchemas(list)).toEqual(['public'])
  })
})

describe('explainRestoreFailure', () => {
  it('names the missing role and says nothing was changed', () => {
    const msg = explainRestoreFailure('psql:/tmp/x.sql:9: ERROR:  role "app_reader" does not exist', 'acme-2')
    expect(msg).toContain('"app_reader"')
    expect(msg).toContain('Nothing was changed')
  })

  it('bounds the error text', () => {
    expect(explainRestoreFailure('x'.repeat(100_000), 'acme-2').length).toBeLessThan(1000)
  })
})

// ---- unique file names (class: two writers, one name) ----------------------------------------

describe('claimBackupFile', () => {
  let dir: string
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-claim-'))
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  it('20 concurrent claims in one second get 20 different, parseable names', async () => {
    const { claimBackupFile, parseBackupFileName } = await import('@/lib/backup')
    const at = new Date('2026-12-25T05:00:00.100Z')
    const claims = await Promise.all(Array.from({ length: 20 }, () => claimBackupFile(dir, 'acme-1', 'database', at)))
    expect(new Set(claims.map((c) => c.fileName)).size).toBe(20)
    for (const c of claims) {
      expect(parseBackupFileName(c.fileName)?.slug).toBe('acme-1')
      expect(((await fs.stat(c.filePath)).mode & 0o777).toString(8)).toBe('600')
    }
  })

  it.each(['database', 'storage'] as const)('a %s name already on disk is never reused', async (kind) => {
    const { claimBackupFile, backupFileName } = await import('@/lib/backup')
    const at = new Date('2026-12-25T05:00:00.000Z')
    const existing = path.join(dir, backupFileName('acme-1', kind, at))
    await fs.writeFile(existing, 'first backup')
    const claim = await claimBackupFile(dir, 'acme-1', kind, at)
    expect(claim.filePath).not.toBe(existing)
    expect(await fs.readFile(existing, 'utf8')).toBe('first backup')
  })

  it('a leftover sidecar (roles file or manifest) also blocks its name', async () => {
    const { claimBackupFile, backupFileName } = await import('@/lib/backup')
    const at = new Date('2026-12-25T05:00:00.000Z')
    const name = backupFileName('acme-1', 'database', at)
    await fs.writeFile(path.join(dir, `${name}.roles.sql`), 'CREATE ROLE a;')
    const claim = await claimBackupFile(dir, 'acme-1', 'database', at)
    expect(claim.fileName).not.toBe(name)
  })

  it('a different project in the same directory layout is not affected', async () => {
    const { claimBackupFile } = await import('@/lib/backup')
    const at = new Date('2026-12-25T05:00:00.000Z')
    const a = await claimBackupFile(dir, 'acme-1', 'database', at)
    const b = await claimBackupFile(dir, 'acme-2', 'database', at)
    expect(a.fileName.startsWith('acme-1_')).toBe(true)
    expect(b.fileName.startsWith('acme-2_')).toBe(true)
  })

  it('fails with a clear error when the directory cannot be written, and claims nothing', async () => {
    const { claimBackupFile } = await import('@/lib/backup')
    await expect(claimBackupFile(path.join(dir, 'missing', 'deeper'), 'acme-1', 'database', new Date())).rejects.toThrow()
  })
})

// ---------------------------------------------------------------------------------------------
// Round 3. Class: statements of the rendered replay that end the script's own transaction, and
// names from the backup that end its dollar quotes. The render shell is run for real (bash + awk)
// with a fake pg_restore that prints a fixture, so the shapes below are what is really parsed.
// ---------------------------------------------------------------------------------------------
import { execFileSync, spawnSync } from 'child_process'
import * as nodeFs from 'fs'
import { pickDollarTag, RENDER_REPLAY_SH } from '@/lib/backup-restore-grants'

describe('RENDER_REPLAY_SH: no transaction control reaches the replay', () => {
  let dir: string
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'smbt-render-'))
  })
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true })
  })

  function render(fixture: string): { code: number; out: string; stderr: string; args: string } {
    // A fake pg_restore: records its argv, prints the fixture.
    const bin = path.join(dir, 'bin')
    execFileSync('mkdir', ['-p', bin])
    const fix = path.join(dir, 'fixture.sql')
    execFileSync('cp', ['/dev/null', fix])
    nodeFs.writeFileSync(fix, fixture)
    nodeFs.writeFileSync(
      path.join(bin, 'pg_restore'),
      `#!/bin/sh\necho "$@" > "${dir}/argv"\ncat "${fix}"\n`,
      { mode: 0o755 }
    )
    const out = path.join(dir, 'out.sql')
    const r = spawnSync('bash', ['-c', RENDER_REPLAY_SH, 'smbt-render', '/l', '/d', out, '--no-acl'], {
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
      encoding: 'utf8',
    })
    const text = nodeFs.existsSync(out) ? nodeFs.readFileSync(out, 'utf8') : ''
    const argv = nodeFs.existsSync(path.join(dir, 'argv')) ? nodeFs.readFileSync(path.join(dir, 'argv'), 'utf8') : ''
    return { code: r.status ?? -1, out: text, stderr: r.stderr, args: argv }
  }

  const header = '--\n-- PostgreSQL database dump\n--\n\nSET statement_timeout = 0;\nBEGIN;\n\n'

  it('asks pg_restore for ONE transaction (no per-large-object BEGIN/COMMIT) and passes the flags on', () => {
    const r = render(`${header}CREATE TABLE t (a int);\n\nCOMMIT;\n`)
    expect(r.args).toContain('--single-transaction')
    expect(r.args).toContain('--no-owner')
    expect(r.args).toContain('--no-acl')
    expect(r.args).toContain('--clean')
    expect(r.args).toContain('-L /l')
  })

  it('drops the header BEGIN and the final COMMIT and keeps everything else, in order', () => {
    const r = render(`${header}CREATE TABLE t (a int);\nSELECT pg_catalog.lo_open('1', 131072);\n\nCOMMIT;\n\n-- Completed\n`)
    expect(r.code).toBe(0)
    expect(r.out).not.toMatch(/^BEGIN;$/m)
    // the final COMMIT is dropped: the line "COMMIT;" must not be in the output at all
    expect(r.out.match(/^COMMIT;$/gm) ?? []).toHaveLength(0)
    expect(r.out).toContain('CREATE TABLE t (a int);')
    expect(r.out).toContain('lo_open')
    expect(r.out).toContain('-- Completed')
  })

  it('a data row that reads COMMIT; or BEGIN; is left alone (only the header and the tail count)', () => {
    const body = 'COPY public.t (a) FROM stdin;\nCOMMIT;\nBEGIN;\n\\.\n\nSELECT 1;\n'
    const r = render(`${header}${body}\nCOMMIT;\n`)
    expect(r.code).toBe(0)
    expect(r.out).toContain('COPY public.t (a) FROM stdin;\nCOMMIT;\nBEGIN;\n\\.\n')
  })

  it('a render that is not one transaction is refused (exit 3), so nothing is replayed', () => {
    expect(render('CREATE TABLE t (a int);\n').code).toBe(3)
    expect(render(`${header}CREATE TABLE t (a int);\n`).code).toBe(3) // no COMMIT
    expect(render('CREATE TABLE t (a int);\nCOMMIT;\n').code).toBe(3) // no BEGIN
  })

  it('a replay that switches database (\\connect) is refused', () => {
    const r = render(`${header}\\connect postgres\nCREATE TABLE t (a int);\nCOMMIT;\n`)
    expect(r.code).toBe(3)
    expect(r.stderr).toContain('meta-command')
  })
})

describe('class: names that hold the dollar-quote tag', () => {
  const hostile = ['x$smbt$', 'r$smbt$--', 'a$smbt$;select 1;--', 'smbt', '$smbt', 'smbt$', 'x$smbt1$']
  it.each(hostile)('picks a tag that %j does not contain', (name) => {
    const tag = pickDollarTag([name])
    expect(name.includes(tag)).toBe(false)
    // Names that are not plain identifiers (`;`, leading `$`) are refused outright; the rest must parse.
    if (!/^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/.test(name)) {
      expect(() => buildRestoreScript(PATH, { roles: [name] })).toThrow(/plain identifier/)
      return
    }
    const script = buildRestoreScript(PATH, { roles: [name], coveredSchemas: ['public', name], acl: true })
    expect(script).not.toContain(`$${tag}$;'`)
    // every DO block is opened and closed by the same tag, and the name never contains `$tag$`
    expect((script.match(new RegExp(`\\$${tag}\\$`, 'g')) ?? []).length % 2).toBe(0)
    expect(name.includes(`$${tag}$`)).toBe(false)
  })

  it('with many tags taken it still finds a free one', () => {
    const names = ['smbt', ...Array.from({ length: 20 }, (_, i) => `x_smbt${i + 1}`)]
    expect(names.some((n) => n.includes(pickDollarTag(names)))).toBe(false)
  })
})

describe('explainRestoreFailure: "nothing was changed" only when it is true', () => {
  it.each([
    'psql:/tmp/x.sql:91: WARNING:  there is already a transaction in progress',
    'psql:/tmp/x.sql:91: WARNING:  there is no transaction in progress',
  ])('does not promise it after %j', (warning) => {
    const text = explainRestoreFailure(`${warning}\npsql:/tmp/x.sql:120: ERROR: boom`, 'acme').toLowerCase()
    expect(text).not.toContain('nothing was changed')
    expect(text).toContain('partly applied')
  })

  it('still says it for a clean single-transaction failure', () => {
    expect(explainRestoreFailure('psql:/tmp/x.sql:9: ERROR: boom', 'acme').toLowerCase()).toContain('nothing was changed')
  })
})

describe('RENDER_REPLAY_SH: psql meta-commands are an allowlist', () => {
  const header = '--\n-- dump\n--\n\nBEGIN;\n\n'
  function run(fixture: string) {
    const d = nodeFs.mkdtempSync(path.join(os.tmpdir(), 'smbt-meta-'))
    try {
      nodeFs.mkdirSync(path.join(d, 'bin'))
      nodeFs.writeFileSync(path.join(d, 'fix.sql'), fixture)
      nodeFs.writeFileSync(path.join(d, 'bin', 'pg_restore'), `#!/bin/sh\ncat "${d}/fix.sql"\n`, { mode: 0o755 })
      const out = path.join(d, 'out.sql')
      const r = spawnSync('bash', ['-c', RENDER_REPLAY_SH, 'smbt-render', '/l', '/d', out], {
        env: { ...process.env, PATH: `${path.join(d, 'bin')}:${process.env.PATH}` },
        encoding: 'utf8',
      })
      return { code: r.status ?? -1, stderr: r.stderr, out: nodeFs.existsSync(out) ? nodeFs.readFileSync(out, 'utf8') : '' }
    } finally {
      nodeFs.rmSync(d, { recursive: true, force: true })
    }
  }

  it.each([
    '\\connect postgres',
    '\\c postgres',
    '\\! id',
    '\\i /etc/passwd',
    '\\o /tmp/x',
    '\\set ON_ERROR_STOP off',
    '\\restrictx',
    '\\restrict',
    '\\unrestrict a b',
  ])('refuses %j', (cmd) => {
    const r = run(`${header}${cmd}\nSELECT 1;\n\nCOMMIT;\n`)
    expect(r.code).toBe(3)
    expect(r.stderr).toContain('meta-command')
  })

  it('passes \\restrict / \\unrestrict with a plain key (pg_restore 17.6+) and still drops the COMMIT', () => {
    const r = run(`\\restrict abcDEF123\n${header}SELECT 1;\n\nCOMMIT;\n\\unrestrict abcDEF123\n`)
    expect(r.code).toBe(0)
    expect(r.out).toContain('\\restrict abcDEF123')
    expect(r.out).toContain('\\unrestrict abcDEF123')
    expect(r.out.match(/^COMMIT;$/gm) ?? []).toHaveLength(0)
  })

  it('a COPY data line that starts with a backslash is data, not a meta-command', () => {
    const r = run(`${header}COPY public.t (a) FROM stdin;\n\\connect evil\n\\\\x\n\\.\n\nSELECT 1;\n\nCOMMIT;\n`)
    expect(r.code).toBe(0)
    expect(r.out).toContain('\\connect evil')
  })
})
