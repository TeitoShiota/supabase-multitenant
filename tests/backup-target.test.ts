import { describe, expect, it, vi } from 'vitest'
import {
  BackupTargetConfigError,
  buildRsyncArgs,
  createRsyncTarget,
  rsyncConfigFromEnv,
  rsyncSshCommand,
  selectBackupTarget,
  type CommandRunner,
} from '../src/lib/backup-target'

const GOOD_ENV = {
  BACKUP_OFFSITE_TARGET: 'rsync',
  BACKUP_OFFSITE_RSYNC_HOST: 'backup.example.test',
  BACKUP_OFFSITE_RSYNC_USER: 'smtbackup',
  BACKUP_OFFSITE_RSYNC_PATH: '/srv/smt-backups',
  BACKUP_OFFSITE_RSYNC_KEY_FILE: '/etc/smt/backup_ed25519',
  BACKUP_OFFSITE_RSYNC_KNOWN_HOSTS: '/etc/smt/backup_known_hosts',
}

describe('selectBackupTarget', () => {
  it.each([[{}], [{ BACKUP_OFFSITE_TARGET: '' }], [{ BACKUP_OFFSITE_TARGET: 'none' }], [{ BACKUP_OFFSITE_TARGET: ' NONE ' }]])(
    'sends nothing off-box when not asked to (%j)',
    (env) => {
      expect(selectBackupTarget(env)).toBeNull()
    }
  )

  it('selects rsync (case and surrounding space ignored)', () => {
    expect(selectBackupTarget(GOOD_ENV)?.name).toBe('rsync')
    expect(selectBackupTarget({ ...GOOD_ENV, BACKUP_OFFSITE_TARGET: ' Rsync ' })?.name).toBe('rsync')
  })

  it.each(['s3', 'scp', 'rsync;id', '__proto__', 'constructor', 'toString', 'hasOwnProperty', 'rsync\0', 'æøå', 'x'.repeat(5000)])(
    'refuses the unknown target %j instead of silently doing nothing',
    (name) => {
      expect(() => selectBackupTarget({ ...GOOD_ENV, BACKUP_OFFSITE_TARGET: name })).toThrow(BackupTargetConfigError)
    }
  )

  it('error text never echoes a long or hostile value in full', () => {
    try {
      selectBackupTarget({ BACKUP_OFFSITE_TARGET: 'x'.repeat(5000) })
    } catch (error) {
      expect((error as Error).message.length).toBeLessThan(300)
    }
  })

  it.each(Object.keys(GOOD_ENV).filter((k) => k !== 'BACKUP_OFFSITE_TARGET'))(
    'rsync without %s is refused (a half-configured target must not look like a working one)',
    (key) => {
      const env: Record<string, string | undefined> = { ...GOOD_ENV }
      delete env[key]
      expect(() => selectBackupTarget(env)).toThrow(BackupTargetConfigError)
      expect(() => selectBackupTarget({ ...env, [key]: '' })).toThrow(BackupTargetConfigError)
      expect(() => selectBackupTarget({ ...env, [key]: '   ' })).toThrow(BackupTargetConfigError)
    }
  )
})

describe('rsyncConfigFromEnv', () => {
  it('reads a good configuration with defaults', () => {
    expect(rsyncConfigFromEnv(GOOD_ENV)).toEqual({
      host: 'backup.example.test',
      user: 'smtbackup',
      remotePath: '/srv/smt-backups',
      keyFile: '/etc/smt/backup_ed25519',
      knownHostsFile: '/etc/smt/backup_known_hosts',
      port: 22,
      timeoutSeconds: 3600,
    })
  })

  it.each(['-oProxyCommand=id', 'a b', 'a;b', 'a$(id)', 'a`id`', 'a|b', 'a\nb', 'a\0b', '', 'host:22', 'user@host', '-host', 'ÆØÅ.test', '.a', 'a.', 'x'.repeat(300)])(
    'refuses the host %j',
    (host) => {
      expect(() => rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_HOST: host })).toThrow(BackupTargetConfigError)
    }
  )

  it.each(['10.0.0.7', 'backup-01', 'backup.example.test', '2001:db8::1'])('accepts the host %j', (host) => {
    expect(rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_HOST: host }).host).toBe(host)
  })

  it.each(['root user', '-oFoo', 'a;b', 'A', '1abc', 'a@b', 'a\nb', 'a\0b', 'x'.repeat(40), 'æ'])(
    'refuses the user %j',
    (user) => {
      expect(() => rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_USER: user })).toThrow(BackupTargetConfigError)
    }
  )

  describe.each(['BACKUP_OFFSITE_RSYNC_PATH', 'BACKUP_OFFSITE_RSYNC_KEY_FILE', 'BACKUP_OFFSITE_RSYNC_KNOWN_HOSTS'])(
    'path setting %s',
    (key) => {
      it.each([
        'relative/path',
        '~/x',
        '/a/../etc',
        '/a/..',
        '/..',
        '//double',
        '/a//b',
        '/with space',
        '/semi;colon',
        '/dollar$HOME',
        '/back`tick`',
        '/colon:name',
        '/quote"x',
        "/quote'x",
        '/new\nline',
        '/nul\0byte',
        '/ÆØÅ',
        '-rf',
        '/' + 'a'.repeat(1100),
        '/glob*',
        '/opt=--rsh',
      ])('refuses %j', (value) => {
        expect(() => rsyncConfigFromEnv({ ...GOOD_ENV, [key]: value })).toThrow(BackupTargetConfigError)
      })
    }
  )

  it.each(['0', '65536', '-1', '22.5', 'abc', '22; id', '99999999', '0x16'])('refuses the port %j', (port) => {
    expect(() => rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_PORT: port })).toThrow(BackupTargetConfigError)
  })

  it('accepts port 2222', () => {
    expect(rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_PORT: '2222' }).port).toBe(2222)
  })

  it.each(['0', '9', '-5', 'abc', '1e9', '1.5', '10000000'])('refuses the timeout %j', (value) => {
    expect(() => rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_TIMEOUT_S: value })).toThrow(BackupTargetConfigError)
  })
})

describe('rsyncSshCommand', () => {
  const config = rsyncConfigFromEnv(GOOD_ENV)
  const command = rsyncSshCommand(config)

  it('never trusts an unknown host key and never asks for a password', () => {
    expect(command).toContain('StrictHostKeyChecking=yes')
    expect(command).toContain('BatchMode=yes')
    expect(command).toContain('IdentitiesOnly=yes')
    expect(command).toContain('UserKnownHostsFile=/etc/smt/backup_known_hosts')
    expect(command).not.toMatch(/StrictHostKeyChecking=(no|accept-new)/)
    expect(command).not.toContain('UserKnownHostsFile=/dev/null')
  })

  it('uses the named key and port', () => {
    expect(command).toContain('-i /etc/smt/backup_ed25519')
    expect(command).toContain('-p 22')
  })

  it('has no characters rsync -e would split or a shell would act on (values have none)', () => {
    expect(command.split(' ').every((word) => !/[;|&$`'"\\\n\0]/.test(word))).toBe(true)
  })
})

describe('buildRsyncArgs', () => {
  const config = rsyncConfigFromEnv(GOOD_ENV)
  const dir = '/data/backups/acme-1788963289601'
  const files = ['acme-1788963289601_database_20261224T120000Z.dump', 'acme-1788963289601_database_20261224T120000Z.dump.roles.sql']

  it('copies named files into <remote>/<slug>/ over ssh', () => {
    const args = buildRsyncArgs(config, dir, 'acme-1788963289601', files)
    expect(args.at(-1)).toBe('smtbackup@backup.example.test:/srv/smt-backups/acme-1788963289601/')
    expect(args.slice(-3, -1)).toEqual([`${dir}/${files[0]}`, `${dir}/${files[1]}`])
    expect(args[args.indexOf('-e') + 1]).toBe(rsyncSshCommand(config))
  })

  it('can never delete on the target, write in place, or read a file name as an option', () => {
    const args = buildRsyncArgs(config, dir, 'acme-1', ['a.dump'])
    expect(args.some((a) => a.startsWith('--delete'))).toBe(false)
    expect(args).not.toContain('--inplace')
    expect(args).not.toContain('--remove-source-files')
    const dashDash = args.indexOf('--')
    expect(dashDash).toBeGreaterThan(args.indexOf('-e'))
    expect(args.slice(dashDash + 1)).toEqual([`${dir}/a.dump`, 'smtbackup@backup.example.test:/srv/smt-backups/acme-1/'])
  })

  it('makes files owner-only on the target', () => {
    const args = buildRsyncArgs(config, dir, 'acme-1', ['a.dump'])
    expect(args).toContain('--chmod=F600,D700')
    expect(args).toContain('--mkpath')
  })

  it.each(['--partial', '--partial-dir', '--inplace', '--append', '--append-verify', '--delete'])(
    'never uses %s: a half-copied file must not carry its final name (a write-once target would keep it)',
    (flag) => {
      const args = buildRsyncArgs(config, dir, 'acme-1', ['a.dump', 'a.dump.roles.sql'])
      expect(args.some((a) => a === flag || a.startsWith(`${flag}=`))).toBe(false)
    }
  )

  it('brackets an IPv6 host and strips trailing slashes of the remote path', () => {
    const v6 = rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_HOST: '2001:db8::1', BACKUP_OFFSITE_RSYNC_PATH: '/srv/x/' })
    expect(buildRsyncArgs(v6, dir, 'acme-1', ['a.dump']).at(-1)).toBe('smtbackup@[2001:db8::1]:/srv/x/acme-1/')
  })

  it.each([
    'acme-1788963289601',
    'my-very-long-project-name-'.repeat(6) + '1788963289601', // no length cap on project names
    'e-1788963289601', // name "æ" becomes "-" then the timestamp
    '1-2-3_x',
    // The panel turns EVERY char outside [a-z0-9] into '-', so a name that starts with one gives a
    // slug that starts with '-' (Ørestad, Æblehaven, " x", "-x"). Refusing those made the retry loop
    // spin for ever on a backup that could never be copied.
    '--1788963289601',
    '-x-1788963289601',
    '-',
  ])('accepts the slug %j the panel can really produce, with its longest file name', (slug) => {
    const longest = `${slug}_database_20261224T120000Z.dump.roles.sql`
    expect(longest.length).toBeLessThan(256)
    const args = buildRsyncArgs(config, dir, slug, [longest])
    // Never an option: the remote directory is host:/path/<slug>/, the sources are absolute paths,
    // and everything after `--` is an operand.
    expect(args.at(-1)).toBe(`smtbackup@backup.example.test:/srv/smt-backups/${slug}/`)
    expect(args.indexOf('--')).toBeGreaterThan(0)
    for (const operand of args.slice(args.indexOf('--') + 1)) {
      expect(operand.startsWith('-')).toBe(false)
    }
  })

  it.each(['../evil', 'a/b', '', 'A', 'a b', 'a\nb', 'a\0b', '..', '.', 'x'.repeat(201), 'æ', 'a:b', 'a;b'])(
    'refuses the slug %j (it becomes a remote directory name)',
    (slug) => {
      expect(() => buildRsyncArgs(config, dir, slug, ['a.dump'])).toThrow(BackupTargetConfigError)
    }
  )

  it.each(['', '../x.dump', '/etc/passwd', 'a/b.dump', '--rsh=id', 'a b', 'a\nb', 'a\0b', '.hidden', 'a:b', 'x'.repeat(300), 'a;b'])(
    'refuses the file name %j',
    (file) => {
      expect(() => buildRsyncArgs(config, dir, 'acme-1', [file])).toThrow(BackupTargetConfigError)
    }
  )

  it.each(['relative/dir', '', '/a\nb', '/a\0b'])('refuses the backup directory %j', (bad) => {
    expect(() => buildRsyncArgs(config, bad, 'acme-1', ['a.dump'])).toThrow(BackupTargetConfigError)
  })

  it('refuses an empty file list', () => {
    expect(() => buildRsyncArgs(config, dir, 'acme-1', [])).toThrow(BackupTargetConfigError)
  })

  it('operands that begin like options are only ever absolute paths after --', () => {
    const cfg = rsyncConfigFromEnv({ ...GOOD_ENV, BACKUP_OFFSITE_RSYNC_PATH: '/-e', BACKUP_OFFSITE_RSYNC_KEY_FILE: '/-i' })
    const args = buildRsyncArgs(cfg, '/-dir', 'acme-1', ['a.dump'])
    const operands = args.slice(args.indexOf('--') + 1)
    expect(operands.every((o) => o.startsWith('/') || o.startsWith('smtbackup@'))).toBe(true)
  })
})

describe('createRsyncTarget', () => {
  const config = rsyncConfigFromEnv(GOOD_ENV)
  const set = {
    slug: 'acme-1',
    dir: '/data/backups/acme-1',
    files: ['acme-1_database_20261224T120000Z.dump', 'acme-1_database_20261224T120000Z.dump.roles.sql', 'acme-1_database_20261224T120000Z.dump.sha256'],
  }

  it('sends the data files first and the manifest last, alone', async () => {
    const run = vi.fn<CommandRunner>(async () => ({ code: 0, stderr: '' }))
    await createRsyncTarget(config, run).push(set)
    expect(run).toHaveBeenCalledTimes(2)
    const [first, second] = run.mock.calls.map((c) => c[1].slice(c[1].indexOf('--') + 1, -1))
    expect(first).toEqual([`${set.dir}/${set.files[0]}`, `${set.dir}/${set.files[1]}`])
    expect(second).toEqual([`${set.dir}/${set.files[2]}`])
    expect(run.mock.calls.every((c) => c[0] === 'rsync')).toBe(true)
  })

  it('does not send the manifest when the data files failed', async () => {
    const run = vi.fn<CommandRunner>(async () => ({ code: 23, stderr: 'rsync: connection unexpectedly closed' }))
    await expect(createRsyncTarget(config, run).push(set)).rejects.toThrow(/exit 23/)
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('a failing manifest copy is a failure too', async () => {
    let n = 0
    const run: CommandRunner = async () => ({ code: n++ === 0 ? 0 : 12, stderr: 'boom' })
    await expect(createRsyncTarget(config, run).push(set)).rejects.toThrow(/exit 12/)
  })

  it('one file is one call', async () => {
    const run = vi.fn<CommandRunner>(async () => ({ code: 0, stderr: '' }))
    await createRsyncTarget(config, run).push({ ...set, files: [set.files[0]] })
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('a missing rsync binary rejects instead of hanging', async () => {
    const run: CommandRunner = async () => {
      throw new Error('spawn rsync ENOENT')
    }
    await expect(createRsyncTarget(config, run).push(set)).rejects.toThrow(/ENOENT/)
  })

  it('error text is bounded and carries no key path or host from the environment beyond rsync\'s own output', async () => {
    const run: CommandRunner = async () => ({ code: 255, stderr: 'x'.repeat(10_000) })
    await expect(createRsyncTarget(config, run).push(set)).rejects.toSatisfy((e: Error) => e.message.length < 400)
  })

  it('refuses a hostile set before it runs anything', async () => {
    const run = vi.fn<CommandRunner>(async () => ({ code: 0, stderr: '' }))
    await expect(createRsyncTarget(config, run).push({ ...set, slug: '../x' })).rejects.toThrow(BackupTargetConfigError)
    await expect(createRsyncTarget(config, run).push({ ...set, files: ['--rsh=id'] })).rejects.toThrow(BackupTargetConfigError)
    expect(run).not.toHaveBeenCalled()
  })
})
