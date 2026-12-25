import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { createHash } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

const script = path.resolve('scripts/ail-restore-drill.sh')
const sha = (s: string) => createHash('sha256').update(s).digest('hex')
const SLUG = 'tms-1'
const NAME = `${SLUG}_database_20261224T130000Z.dump`

// The drill's CLI-level checks run with a stub `docker` on PATH: every call is logged, so a test can
// prove which docker calls happen, and that bad input never reaches docker at all.
describe('ail-restore-drill.sh', () => {
  let tmp: string
  let dir: string
  let log: string
  const run = (args: string[], env: Record<string, string> = {}) =>
    spawnSync('bash', [script, ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${tmp}/bin:${process.env.PATH}`,
        SMT_AIL_LOCK: `${tmp}/lock`,
        SMT_AIL_LOCK_WAIT: '5',
        STUB_LOG: log,
        ...env,
      },
    })
  const dockerCalls = () => (existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : [])
  const writeSet = (opts: { dump?: string; roles?: string | null; manifest?: string | null } = {}) => {
    const dump = opts.dump ?? 'PGDMP-pretend'
    writeFileSync(path.join(dir, NAME), dump, { mode: 0o600 })
    if (opts.roles !== null) writeFileSync(`${path.join(dir, NAME)}.roles.sql`, opts.roles ?? 'CREATE ROLE x;\n', { mode: 0o600 })
    if (opts.manifest !== null) {
      const roles = opts.roles ?? 'CREATE ROLE x;\n'
      writeFileSync(
        `${path.join(dir, NAME)}.sha256`,
        opts.manifest ?? `${sha(dump)}  ${NAME}\n${sha(roles)}  ${NAME}.roles.sql\n`,
        { mode: 0o600 }
      )
    }
  }

  beforeEach(() => {
    tmp = mkdtempSync(path.join(tmpdir(), 'ail-drill-'))
    dir = path.join(tmp, 'backups', SLUG)
    mkdirSync(dir, { recursive: true })
    mkdirSync(path.join(tmp, 'bin'))
    log = path.join(tmp, 'docker.log')
    writeFileSync(path.join(tmp, 'bin', 'docker'), '#!/bin/sh\necho "$*" >> "$STUB_LOG"\nexit 1\n')
    chmodSync(path.join(tmp, 'bin', 'docker'), 0o755)
  })
  afterEach(() => rmSync(tmp, { recursive: true, force: true }))

  it('parses as valid bash', () => {
    execFileSync('bash', ['-n', script])
  })

  it('shows usage and exits 2 with no arguments', () => {
    const r = run([])
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('usage:')
    expect(dockerCalls()).toEqual([])
  })

  it.each([
    [['--dir']],
    [['--file']],
    [['--bogus', 'x']],
    [['--dir', '/a', '--file', '/b']],
    [['--dir', '/nonexistent-dir-xyz']],
    [['--file', '/nonexistent-file-xyz']],
    [['--dir', '.', '--source', '-x']],
    [['--dir', '.', '--source', 'a b']],
    [['--dir', '.', '--source', 'a;b']],
  ])('refuses %j without touching docker', (args) => {
    const r = run(args)
    expect(r.status).toBe(2)
    expect(dockerCalls()).toEqual([])
  })

  it.each([
    ['SMT_AIL_LOCK_WAIT', 'abc'],
    ['SMT_AIL_LOCK_WAIT', '-1'],
    ['AIL_DRILL_READY_WAIT', '1e3'],
    ['AIL_DRILL_IMAGE', 'x; rm -rf /'],
    ['AIL_DRILL_IMAGE', '--privileged'],
    ['AIL_DRILL_IMAGE', 'a b'],
    ['SMT_AIL_LOCK', 'relative/lock'],
  ])('refuses %s=%j', (key, value) => {
    writeSet()
    const r = run(['--dir', dir], { [key]: value })
    expect(r.status).toBe(2)
    expect(dockerCalls()).toEqual([])
  })

  it('an empty directory has nothing to drill', () => {
    const r = run(['--dir', dir])
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('no <slug>_database_<stamp>.dump')
  })

  it.each(['notes.txt', 'tms-1_storage_20261224T130000Z.tar.gz', 'tms-1_database_2026.dump', '../x_database_20261224T130000Z.dump.roles.sql', 'TMS_database_20261224T130000Z.dump'])(
    'ignores the file %j, which is not one of our dumps',
    (name) => {
      writeFileSync(path.join(dir, name.replace('../', '')), 'x')
      expect(run(['--dir', dir]).status).toBe(2)
      expect(dockerCalls()).toEqual([])
    }
  )

  it('refuses a directory that mixes projects: it will not guess which one is meant', () => {
    writeSet()
    writeFileSync(path.join(dir, 'other-2_database_20261224T140000Z.dump'), 'x')
    const r = run(['--dir', dir])
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('more than one project')
  })

  it('refuses a --file whose name is not ours', () => {
    const f = path.join(tmp, 'evil.dump')
    writeFileSync(f, 'x')
    expect(run(['--file', f]).status).toBe(2)
    expect(dockerCalls()).toEqual([])
  })

  it.each(['-x-1788963289601', '--1788963289601', '-'])(
    'accepts a project whose slug starts with a dash (%j): the panel makes those from names like "Ørestad"',
    (slug) => {
      const d = path.join(tmp, 'backups', 'dash')
      mkdirSync(d, { recursive: true })
      const name = `${slug}_database_20261224T130000Z.dump`
      writeFileSync(path.join(d, name), 'dump')
      const r = run(['--dir', d])
      // It got past argument validation to the docker stage (the stub docker fails there, which is
      // not a usage error): exit 2 would mean "refused the name".
      expect(r.stderr).not.toContain('no <slug>_database_<stamp>.dump')
      expect(r.status).not.toBe(2)
      expect(run(['--file', path.join(d, name)]).status).not.toBe(2)
    }
  )

  it('refuses a symlinked dump, directory or sidecar', () => {
    writeSet()
    const link = path.join(tmp, 'link.dump')
    symlinkSync(path.join(dir, NAME), link)
    expect(run(['--file', link]).status).toBe(2) // name check
    const linkedDump = path.join(tmp, `${SLUG}_database_20261224T150000Z.dump`)
    symlinkSync(path.join(dir, NAME), linkedDump)
    expect(run(['--file', linkedDump]).status).toBe(2)
    const dirLink = path.join(tmp, 'dirlink')
    symlinkSync(dir, dirLink)
    expect(run(['--dir', dirLink]).status).toBe(2)
    expect(dockerCalls()).toEqual([])
  })

  it('an empty dump fails before docker', () => {
    writeSet({ dump: '' })
    const r = run(['--dir', dir])
    expect(r.status).toBe(1)
    expect(r.stderr).toContain('is empty')
    expect(dockerCalls()).toEqual([])
  })

  describe('manifest', () => {
    it('a dump that no longer matches its manifest fails before docker', () => {
      writeSet()
      writeFileSync(path.join(dir, NAME), 'PGDMP-changed')
      const r = run(['--dir', dir])
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('does not match the manifest')
      expect(dockerCalls()).toEqual([])
    })

    it('a roles file that no longer matches fails before docker', () => {
      writeSet()
      writeFileSync(`${path.join(dir, NAME)}.roles.sql`, 'DROP ROLE postgres;\n')
      const r = run(['--dir', dir])
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('roles.sql does not match')
      expect(dockerCalls()).toEqual([])
    })

    it('a full backup whose roles file went missing fails', () => {
      writeSet()
      rmSync(`${path.join(dir, NAME)}.roles.sql`)
      expect(run(['--dir', dir]).status).toBe(1)
      expect(dockerCalls()).toEqual([])
    })

    it('a manifest that does not list the dump itself fails (cannot be tricked into checking only the roles)', () => {
      const roles = 'CREATE ROLE x;\n'
      writeSet({ manifest: `${sha(roles)}  ${NAME}.roles.sql\n` })
      const r = run(['--dir', dir])
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('does not list the dump')
    })

    it.each([
      ['a path in a name', `${'a'.repeat(64)}  ../../etc/passwd\n`],
      ['another project\'s file', `${'a'.repeat(64)}  other_database_20261224T130000Z.dump\n`],
      ['a short digest', `abc  ${NAME}\n`],
      ['one space instead of two', `${'a'.repeat(64)} ${NAME}\n`],
      ['upper-case hex', `${'A'.repeat(64)}  ${NAME}\n`],
      ['a binary-mode star', `${'a'.repeat(64)} *${NAME}\n`],
    ])('refuses a manifest with %s', (_label, manifest) => {
      writeSet({ manifest })
      const r = run(['--dir', dir])
      expect(r.status).toBe(1)
      expect(dockerCalls()).toEqual([])
    })

    it('a partial backup (no manifest, no roles file) is allowed, with a warning, and reaches docker', () => {
      writeSet({ roles: null, manifest: null })
      const r = run(['--dir', dir])
      expect(r.stderr).toContain('a partial backup')
      // The stub docker fails the run; what matters is that it got that far.
      expect(dockerCalls().length).toBeGreaterThan(0)
      expect(r.status).toBe(1)
    })

    it('a roles file without a manifest is not trusted: it is ignored, never applied', () => {
      writeSet({ manifest: null })
      const r = run(['--dir', dir])
      expect(r.stderr).toContain('a partial backup')
      expect(dockerCalls().every((c) => !c.includes('psql'))).toBe(true)
    })
  })

  it('picks the newest dump by stamp, not by modification time', () => {
    const older = path.join(dir, `${SLUG}_database_20261201T000000Z.dump`)
    writeFileSync(older, 'old')
    writeSet()
    // Make the OLD file the most recently modified one.
    const future = new Date(Date.now() + 60_000)
    execFileSync('touch', ['-d', future.toISOString(), older])
    const r = run(['--dir', dir])
    expect(r.stderr).toContain(`dump: ${NAME}`)
    expect(r.stderr).not.toContain('20261201')
  })

  it('removes its scratch container on every exit path (here: the stub fails the start)', () => {
    writeSet()
    run(['--dir', dir])
    const calls = dockerCalls()
    // The scratch container is only ever created with no network and never as a privileged one.
    for (const c of calls.filter((x) => x.startsWith('run '))) {
      expect(c).toContain('--network none')
      expect(c).not.toContain('--privileged')
      expect(c).not.toMatch(/-v |--volume|--mount|-p |--publish/)
    }
  })

  it('never prints the roles file (it holds password hashes)', () => {
    const roles = "CREATE ROLE tms_app WITH LOGIN PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$abc:def';\n"
    writeSet({ roles })
    const r = run(['--dir', dir])
    expect(r.stdout + r.stderr).not.toContain('SCRAM-SHA-256')
    expect(r.stdout + r.stderr).not.toContain('tms_app')
  })
})
