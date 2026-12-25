/**
 * Off-box copy of backups: a pluggable target.
 *
 * A backup on the same host as the database it protects is not a backup: a dead disk or a deleted
 * host takes both. After a backup completes, `pushBackupFiles` copies its files to a target chosen
 * by `BACKUP_OFFSITE_TARGET`:
 *
 *   none   (default)  nothing leaves the box
 *   rsync             rsync over SSH to a host the operator names
 *
 * Adding a target means adding an entry to TARGET_FACTORIES; nothing else changes.
 *
 * Configuration comes from the environment only (read at call time, never logged):
 *   BACKUP_OFFSITE_TARGET              none | rsync
 *   BACKUP_OFFSITE_RSYNC_HOST          host name or IP of the receiving box
 *   BACKUP_OFFSITE_RSYNC_USER          SSH user on that host
 *   BACKUP_OFFSITE_RSYNC_PATH          absolute directory on that host; one sub-directory per project
 *   BACKUP_OFFSITE_RSYNC_KEY_FILE      absolute path of the SSH private key (a file, never a value)
 *   BACKUP_OFFSITE_RSYNC_KNOWN_HOSTS   absolute path of a known_hosts file that lists the host
 *   BACKUP_OFFSITE_RSYNC_PORT          optional, default 22
 *   BACKUP_OFFSITE_RSYNC_TIMEOUT_S     optional, default 3600 (an I/O stall longer than this fails the copy)
 *
 * Host keys are always verified (StrictHostKeyChecking=yes against the named known_hosts file):
 * a copy that trusts whatever answers would ship dumps, with password hashes, to an impostor.
 * Every value is checked against a strict character set before it reaches an argument vector,
 * and no command is ever built by string concatenation, so no value can add an option or a command.
 */

import { spawn } from 'child_process'
import * as path from 'path'

export class BackupTargetConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BackupTargetConfigError'
  }
}

export interface BackupFileSet {
  /** The project slug: the sub-directory the files land in on the target. */
  slug: string
  /** Absolute directory holding the files. */
  dir: string
  /**
   * File names (no paths), in the order they must arrive. The last one is the "this set is
   * complete" marker (the sha256 manifest for a database backup): it is sent only after the rest
   * arrived, so a reader that sees it knows everything it lists is there.
   */
  files: string[]
}

export interface BackupTarget {
  readonly name: string
  push(set: BackupFileSet): Promise<void>
}

export type CommandRunner = (
  command: string,
  args: string[],
  options: { timeoutMs: number }
) => Promise<{ code: number; stderr: string }>

const HOST = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const IPV6 = /^[0-9A-Fa-f:]{2,45}$/
const USER = /^[a-z_][a-z0-9_-]{0,31}$/
const SAFE_ABS_PATH = /^\/[A-Za-z0-9._/-]{0,1023}$/
// Every slug the panel can make: name with anything but [a-z0-9] turned into '-', then '-<ms timestamp>'. No
// length cap exists upstream, so allow what a file name can carry (slug + '_database_<stamp>.dump.roles.sql' < 255).
const SLUG = /^[a-z0-9_-]{1,200}$/
const FILE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,254}$/

function requireEnv(env: Record<string, string | undefined>, key: string): string {
  const value = env[key]
  if (value === undefined || value.trim() === '') throw new BackupTargetConfigError(`${key} is not set`)
  return value
}

function checkAbsolutePath(key: string, value: string): string {
  if (!SAFE_ABS_PATH.test(value) || value.split('/').includes('..') || value.includes('//')) {
    throw new BackupTargetConfigError(
      `${key} must be an absolute path of letters, digits, . _ - and / (no "..", no spaces)`
    )
  }
  return value
}

export interface RsyncTargetConfig {
  host: string
  user: string
  remotePath: string
  keyFile: string
  knownHostsFile: string
  port: number
  timeoutSeconds: number
}

export function rsyncConfigFromEnv(env: Record<string, string | undefined>): RsyncTargetConfig {
  const host = requireEnv(env, 'BACKUP_OFFSITE_RSYNC_HOST')
  if (!HOST.test(host) && !(host.includes(':') && IPV6.test(host))) {
    throw new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_HOST is not a host name or IP address')
  }
  if (host.startsWith('-')) throw new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_HOST is not a host name')
  const user = requireEnv(env, 'BACKUP_OFFSITE_RSYNC_USER')
  if (!USER.test(user)) throw new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_USER is not a plain user name')
  const remotePath = checkAbsolutePath('BACKUP_OFFSITE_RSYNC_PATH', requireEnv(env, 'BACKUP_OFFSITE_RSYNC_PATH'))
  const keyFile = checkAbsolutePath('BACKUP_OFFSITE_RSYNC_KEY_FILE', requireEnv(env, 'BACKUP_OFFSITE_RSYNC_KEY_FILE'))
  const knownHostsFile = checkAbsolutePath(
    'BACKUP_OFFSITE_RSYNC_KNOWN_HOSTS',
    requireEnv(env, 'BACKUP_OFFSITE_RSYNC_KNOWN_HOSTS')
  )

  const portText = env.BACKUP_OFFSITE_RSYNC_PORT?.trim() || '22'
  const port = /^\d{1,5}$/.test(portText) ? Number(portText) : NaN
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_PORT must be a port number (1-65535)')
  }
  const timeoutText = env.BACKUP_OFFSITE_RSYNC_TIMEOUT_S?.trim() || '3600'
  const timeoutSeconds = /^\d{1,6}$/.test(timeoutText) ? Number(timeoutText) : NaN
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 10) {
    throw new BackupTargetConfigError('BACKUP_OFFSITE_RSYNC_TIMEOUT_S must be a number of seconds (at least 10)')
  }
  return { host, user, remotePath, keyFile, knownHostsFile, port, timeoutSeconds }
}

/** The ssh command rsync runs, as one string (rsync splits `-e` on spaces; every value has none). */
export function rsyncSshCommand(config: RsyncTargetConfig): string {
  return [
    'ssh',
    '-i',
    config.keyFile,
    '-p',
    String(config.port),
    '-o',
    'BatchMode=yes',
    '-o',
    'IdentitiesOnly=yes',
    '-o',
    'StrictHostKeyChecking=yes',
    '-o',
    `UserKnownHostsFile=${config.knownHostsFile}`,
    '-o',
    'ConnectTimeout=20',
    '-o',
    'ServerAliveInterval=15',
    '-o',
    'ServerAliveCountMax=4',
  ].join(' ')
}

/**
 * The rsync argument vector for one batch of files of one project. Pure: unit tested.
 *
 *  - never `--delete`: the target keeps its own history, and a bug here must not erase it;
 *  - never `--inplace` and never `--partial`: rsync writes a temp file (`.name.XXXXXX`) and renames
 *    it when the file is complete, so a half-copied file never carries its final name on the
 *    target. `--partial` would keep the half file UNDER the final name, and a write-once target
 *    (which refuses to overwrite) would then keep the truncated file for good while the retry
 *    reports success;
 *  - `--chmod`: files arrive owner-only (they hold data and password hashes);
 *  - `--` before the operands, so a file name can never be read as an option.
 */
export function buildRsyncArgs(
  config: RsyncTargetConfig,
  dir: string,
  slug: string,
  files: string[]
): string[] {
  if (!SLUG.test(slug)) throw new BackupTargetConfigError(`not a project slug: ${JSON.stringify(slug)}`)
  if (!path.isAbsolute(dir) || dir.includes('\0') || /[\n\r]/.test(dir)) {
    throw new BackupTargetConfigError('backup directory must be an absolute path')
  }
  if (files.length === 0) throw new BackupTargetConfigError('no files to copy')
  for (const file of files) {
    if (!FILE_NAME.test(file)) throw new BackupTargetConfigError(`not a plain file name: ${JSON.stringify(file)}`)
  }
  const remoteDir = `${config.remotePath.replace(/\/+$/, '')}/${slug}/`
  const destination = `${config.user}@${config.host.includes(':') ? `[${config.host}]` : config.host}:${remoteDir}`
  return [
    '--archive',
    '--mkpath',
    '--chmod=F600,D700',
    '--no-motd',
    `--timeout=${config.timeoutSeconds}`,
    '-e',
    rsyncSshCommand(config),
    '--',
    ...files.map((file) => path.join(dir, file)),
    destination,
  ]
}

export function defaultRunner(): CommandRunner {
  return (command, args, { timeoutMs }) =>
    new Promise((resolve, reject) => {
      const child = spawn(command, args, { stdio: ['ignore', 'ignore', 'pipe'] })
      let stderr = ''
      child.stderr.on('data', (chunk) => {
        // Keep the tail only: a huge error stream must not grow without bound.
        stderr = (stderr + chunk.toString()).slice(-4000)
      })
      const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
      child.on('error', (error) => {
        clearTimeout(timer)
        reject(error)
      })
      child.on('close', (code, signal) => {
        clearTimeout(timer)
        resolve({ code: code ?? (signal ? 124 : 1), stderr })
      })
    })
}

export function createRsyncTarget(config: RsyncTargetConfig, run: CommandRunner = defaultRunner()): BackupTarget {
  return {
    name: 'rsync',
    async push(set) {
      if (set.files.length === 0) return
      // Everything but the last file first, then the marker alone: the marker never arrives
      // before the files it vouches for.
      const batches = set.files.length === 1 ? [set.files] : [set.files.slice(0, -1), set.files.slice(-1)]
      for (const batch of batches) {
        const args = buildRsyncArgs(config, set.dir, set.slug, batch)
        const { code, stderr } = await run('rsync', args, { timeoutMs: (config.timeoutSeconds + 60) * 1000 })
        if (code !== 0) {
          throw new Error(`rsync to the off-box target failed (exit ${code}): ${stderr.trim().slice(-300)}`)
        }
      }
    },
  }
}

const TARGET_FACTORIES: Record<string, (env: Record<string, string | undefined>) => BackupTarget | null> = {
  none: () => null,
  rsync: (env) => createRsyncTarget(rsyncConfigFromEnv(env)),
}

/** Names `BACKUP_OFFSITE_TARGET` accepts. */
export const BACKUP_TARGET_NAMES = Object.keys(TARGET_FACTORIES)

/**
 * Choose the target from the environment. `null` = nothing leaves the box. A name nobody knows,
 * or a known target with incomplete or unsafe settings, throws: silently doing nothing would
 * leave an operator believing backups are off-box when they are not.
 */
export function selectBackupTarget(env: Record<string, string | undefined> = process.env): BackupTarget | null {
  const name = (env.BACKUP_OFFSITE_TARGET ?? 'none').trim().toLowerCase() || 'none'
  const factory = Object.hasOwn(TARGET_FACTORIES, name) ? TARGET_FACTORIES[name] : undefined
  if (!factory) {
    throw new BackupTargetConfigError(
      `BACKUP_OFFSITE_TARGET must be one of: ${BACKUP_TARGET_NAMES.join(', ')} (got ${JSON.stringify(name.slice(0, 40))})`
    )
  }
  return factory(env)
}
