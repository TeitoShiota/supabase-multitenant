/**
 * What the last backups of a project say about its safety. Pure: no clock, database, docker or
 * network here, so every state is testable cell by cell (tests/backup-status.test.ts).
 *
 * A project is judged per backup kind (database, storage) from two facts: the newest attempt of
 * that kind, and the newest completed one. Health is the worst of the kinds:
 *
 *   failed          the newest attempt failed, or a `running` row has outlived any real dump
 *   offsite_failed  the newest completed backup could not be copied off-box (the local copy is fine)
 *   stale           no completed database backup inside STALE_FACTOR x the schedule interval
 *   running         an attempt is in progress
 *   ok              the newest attempt completed and its off-box copy is not failing
 *   none            no backup of a known kind exists
 *
 * A storage archive is optional (taken on request), so it can fail or lose its copy but never
 * goes stale.
 */

import { OFFSITE_ABANDONED, OFFSITE_ERROR_PREFIX, OFFSITE_PENDING } from './backup-offsite'

export const STALE_FACTOR = 2
/** A dump that has been `running` this long was interrupted (panel restart, killed process). */
export const RUNNING_TIMEOUT_MS = 6 * 60 * 60 * 1000
export const MAX_ERROR_CHARS = 300

export const BACKUP_STATE_KINDS = ['database', 'storage'] as const
export type BackupStateKind = (typeof BACKUP_STATE_KINDS)[number]

export type BackupHealth = 'none' | 'ok' | 'running' | 'stale' | 'offsite_failed' | 'failed'

/** Worst first: the overall health is the first of these that any kind reports. */
const SEVERITY: BackupHealth[] = ['failed', 'offsite_failed', 'stale', 'running', 'ok', 'none']

export interface BackupStatusRow {
  id: string
  projectId: string
  kind: string
  status: string
  error: string | null
  createdAt: Date | string | number
}

export interface KindSummary {
  state: Exclude<BackupHealth, 'none'>
  /** ISO time of the newest completed backup of this kind, if any. */
  lastCompletedAt: string | null
  /** ISO time of the newest attempt of this kind (any outcome). */
  lastAttemptAt: string
  lastAttemptStatus: 'completed' | 'failed' | 'running'
  /** A short, single-line, secret-scrubbed reason; only set when something is wrong. */
  lastError: string | null
}

export interface ProjectBackupSummary {
  health: BackupHealth
  database: KindSummary | null
  storage: KindSummary | null
}

const URL_CREDENTIALS = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi
// `Bearer x`, `Basic x`: the scheme word is not a key name, so the generic rule below would stop at it.
const AUTH_SCHEME = /\b(bearer|basic)\s+[^\s,;"']+/gi
// A key-ish name, an optional closing quote (JSON), `=` or `:`, then a quoted value or a bare one.
const SECRET_ASSIGNMENT =
  /\b([a-z0-9_]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|key|authorization)[a-z0-9_]*)(["']?)\s*[=:]\s*(?:"[^"]*"|'[^']*'|\S+)/gi
// A JWT (service-role and anon keys, session tokens) is recognisable by its shape alone.
const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+){1,2}/g

// An absolute path at the start of a word (not the `//host/x` of a URL, not `and/or`, not `1/2`):
// where the panel keeps its files is for the operator. `:` ends a path (`tar: /x: failed`).
const HOST_PATH = /(^|[\s"'`(\[=,;])\/[^\s"'`)\]<>,;:]+/g

/** Error text is stored cut to this many characters (see `storedBackupError`). */
export const STORED_ERROR_CAP = 2000
/**
 * A stored text that is at the cap was cut at its head. A row written by code that cut BEFORE it
 * scrubbed can start inside a key or scheme (`SSWORD=<secret>`), which no pattern can recognise any
 * more. On read the head of such a text is dropped, so what follows the cut never reaches a screen.
 * Defence in depth: `storedBackupError` no longer writes such rows.
 */
const CUT_HEAD_DROP_CHARS = 512
const MAX_SCRUB_INPUT_CHARS = 64 * 1024
const OVERSIZED_ERROR = 'The backup failed (the error text is too long to show; see the panel log).'

/** Credentials only: URL userinfo, auth schemes, key=value pairs, JWTs. Never cuts or collapses. */
export function scrubSecrets(text: string): string {
  return text
    .replace(URL_CREDENTIALS, '$1***@')
    .replace(AUTH_SCHEME, '$1 ***')
    .replace(SECRET_ASSIGNMENT, '$1$2=***')
    .replace(JWT_SHAPE, '***')
}

/**
 * What is written to a backup row's `error` column. The WHOLE text is scrubbed first and only
 * then cut to its tail: cutting first can land inside a key name or a scheme (`PGPASS|WORD=...`)
 * and leave the secret that follows looking like plain text, for good, in the database.
 */
export function storedBackupError(text: string, cap: number = STORED_ERROR_CAP): string {
  // Same input cap as the read side: the scrub patterns are quadratic on one huge word, and a
  // text that size is not an error message. No safe cut exists, so it is replaced.
  if (text.length > MAX_SCRUB_INPUT_CHARS) return OVERSIZED_ERROR
  const scrubbed = scrubSecrets(text)
  return scrubbed.length > cap ? scrubbed.slice(-cap) : scrubbed
}

/**
 * Error text goes to a browser and to chat: one line, bounded, with credentials and host paths
 * scrubbed. The WHOLE text is scrubbed first and only then cut: cutting first can land inside a
 * key name or a scheme and leave the secret that follows looking like plain text. The tail is
 * kept, because that is where tools put the cause. A text too large to be a stored error is not
 * scrubbed or cut at all (no safe cut exists): it is replaced.
 */
export function sanitizeBackupError(value: string | null | undefined): string | null {
  if (typeof value !== 'string' || value.length === 0) return null
  if (value.length > MAX_SCRUB_INPUT_CHARS) return OVERSIZED_ERROR
  const text = value.length >= STORED_ERROR_CAP ? value.slice(CUT_HEAD_DROP_CHARS) : value
  const cleaned = scrubSecrets(text)
    .replace(HOST_PATH, '$1<path>')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
  if (cleaned.length === 0) return null
  return cleaned.length > MAX_ERROR_CHARS ? `…${cleaned.slice(-(MAX_ERROR_CHARS - 1))}` : cleaned
}

const KNOWN_STATUSES = ['running', 'completed', 'failed']

function timeOf(value: Date | string | number): number {
  return value instanceof Date ? value.getTime() : new Date(value).getTime()
}

function isKnownKind(kind: string): kind is BackupStateKind {
  return (BACKUP_STATE_KINDS as readonly string[]).includes(kind)
}

function offsiteBroken(error: string | null): boolean {
  if (typeof error !== 'string') return false
  return error.startsWith(OFFSITE_ERROR_PREFIX) || error.startsWith(OFFSITE_ABANDONED)
}

/** The copy was handed to the background and has not finished: it says nothing yet, either way. */
function offsitePending(error: string | null): boolean {
  return typeof error === 'string' && error.startsWith(OFFSITE_PENDING)
}

function summarizeKind(
  kind: BackupStateKind,
  rows: BackupStatusRow[],
  now: number,
  intervalMs: number
): KindSummary | null {
  // Rows with an unreadable time or a status this code does not know cannot be placed in the
  // history: ignore them, do not guess.
  const dated = rows
    .map((row) => ({ row, at: timeOf(row.createdAt) }))
    .filter((entry) => Number.isFinite(entry.at) && KNOWN_STATUSES.includes(entry.row.status))
    .sort((a, b) => b.at - a.at)
  const newest = dated[0]
  if (!newest) return null
  const newestCompleted = dated.find((entry) => entry.row.status === 'completed')
  // A fresh backup starts with its off-box copy `pending`. Until that is decided, the verdict on
  // the copies is the one of the newest backup whose copy IS decided: otherwise every new backup
  // would read as a recovery from a failing target and the failure would be announced again.
  const newestDecided = dated.find(
    (entry) => entry.row.status === 'completed' && !offsitePending(entry.row.error)
  )

  let attempt: KindSummary['lastAttemptStatus']
  let error: string | null = null
  if (newest.row.status === 'completed') {
    attempt = 'completed'
  } else if (newest.row.status === 'running' && now - newest.at < RUNNING_TIMEOUT_MS) {
    attempt = 'running'
  } else if (newest.row.status === 'running') {
    attempt = 'failed'
    error = 'The backup did not finish (the panel restarted or the dump was killed).'
  } else {
    attempt = 'failed'
    error = sanitizeBackupError(newest.row.error) ?? 'The backup failed (see the panel log).'
  }

  let state: KindSummary['state']
  if (attempt === 'failed') {
    state = 'failed'
  } else if (newestDecided && offsiteBroken(newestDecided.row.error)) {
    state = 'offsite_failed'
    error = sanitizeBackupError(newestDecided.row.error)
  } else if (attempt === 'running' && !newestCompleted) {
    state = 'running' // the very first backup is in progress: not yet "overdue"
  } else if (
    kind === 'database' &&
    (!newestCompleted || now - newestCompleted.at > STALE_FACTOR * intervalMs)
  ) {
    state = 'stale'
  } else {
    state = attempt === 'running' ? 'running' : 'ok'
  }

  return {
    state,
    lastCompletedAt: newestCompleted ? new Date(newestCompleted.at).toISOString() : null,
    lastAttemptAt: new Date(newest.at).toISOString(),
    lastAttemptStatus: attempt,
    lastError: state === 'ok' || state === 'running' || state === 'stale' ? null : error,
  }
}

/** Summarize ONE project's backup rows. The caller must pass only that project's rows. */
export function summarizeProjectBackups(
  rows: BackupStatusRow[],
  options: { now: number; intervalMs: number }
): ProjectBackupSummary {
  const byKind: Record<BackupStateKind, KindSummary | null> = { database: null, storage: null }
  for (const kind of BACKUP_STATE_KINDS) {
    const ofKind = rows.filter((row) => row.kind === kind && isKnownKind(row.kind))
    byKind[kind] = summarizeKind(kind, ofKind, options.now, options.intervalMs)
  }
  const states = BACKUP_STATE_KINDS.flatMap((kind) => (byKind[kind] ? [byKind[kind]!.state] : []))
  const health = SEVERITY.find((level) => states.includes(level as KindSummary['state'])) ?? 'none'
  return { health, database: byKind.database, storage: byKind.storage }
}

// --- alerts ----------------------------------------------------------------------------------

export type AlertReason = 'backup_failed' | 'offsite_failed' | 'backup_stale' | 'backup_missing'

export interface AlertCandidate {
  /** Stable identity of the problem: project + kind + reason. */
  key: string
  projectId: string
  slug: string
  kind: BackupStateKind
  reason: AlertReason
  error: string | null
  lastCompletedAt: string | null
  lastAttemptAt: string | null
}

export interface AlertProject {
  projectId: string
  slug: string
  /** When the project was created: a project younger than the stale window is not yet overdue. */
  createdAt: Date | string | number
  summary: ProjectBackupSummary
}

/**
 * What is wrong enough to page someone:
 *   failed / offsite_failed   a backup or its off-box copy failed
 *   stale                     nothing completed in the stale window: the scheduler stopped, or every
 *                             attempt dies before it leaves a row (backup directory unwritable, the
 *                             database gone, the row cannot be created)
 *   missing                   an active project older than the stale window with no database backup
 * A failure that leaves no row cannot show up as `failed`, so `stale` and `missing` are the only
 * signal for it; they must page, or that whole class stays silent.
 */
export function alertCandidates(
  projects: AlertProject[],
  options: { now: number; intervalMs: number }
): AlertCandidate[] {
  const out: AlertCandidate[] = []
  const staleAfterMs = STALE_FACTOR * options.intervalMs
  for (const { projectId, slug, createdAt, summary } of projects) {
    const push = (kind: BackupStateKind, reason: AlertReason, item: KindSummary | null, withError: boolean) =>
      out.push({
        key: `${projectId}:${kind}:${reason}`,
        projectId,
        slug,
        kind,
        reason,
        error: withError ? (item?.lastError ?? null) : null,
        lastCompletedAt: item?.lastCompletedAt ?? null,
        lastAttemptAt: item?.lastAttemptAt ?? null,
      })
    for (const kind of BACKUP_STATE_KINDS) {
      const item = summary[kind]
      if (!item) continue
      // An attempt in flight has no verdict yet: it is neither a recovery nor a new problem. Its
      // kind raises nothing this pass (`undecidedKeyPrefixes` keeps the memory of earlier alerts).
      if (item.lastAttemptStatus === 'running') continue
      if (item.state === 'failed') push(kind, 'backup_failed', item, true)
      else if (item.state === 'offsite_failed') push(kind, 'offsite_failed', item, true)
      else if (item.state === 'stale') push(kind, 'backup_stale', item, false)
    }
    if (!summary.database) {
      const created = timeOf(createdAt)
      // An unreadable creation time counts as old: a bad date must never hide a missing backup.
      if (!Number.isFinite(created) || options.now - created > staleAfterMs) {
        push('database', 'backup_missing', null, false)
      }
    }
  }
  return out
}

/**
 * Key prefixes (`<project>:<kind>:`) whose newest attempt is still running. Such a kind has no
 * verdict: it neither raises a problem nor counts as a recovery, so what was already announced
 * about it must be remembered until the attempt is decided. Otherwise every hourly retry that a
 * pass happens to see in flight would wipe the memory and the failure would be announced again.
 */
export function undecidedKeyPrefixes(projects: AlertProject[]): Set<string> {
  const out = new Set<string>()
  for (const { projectId, summary } of projects) {
    for (const kind of BACKUP_STATE_KINDS) {
      if (summary[kind]?.lastAttemptStatus === 'running') out.add(`${projectId}:${kind}:`)
    }
  }
  return out
}

/**
 * Which candidates are owed a message now. `sent` maps a key to the time of its last message; keys
 * whose problem is gone are dropped from it, so the next failure of that project alerts at once
 * instead of waiting out the repeat window of an old one. Keys under an `undecided` prefix are
 * kept: their kind is mid-attempt and says nothing either way.
 */
export function dueAlerts<T extends { key: string }>(
  candidates: T[],
  sent: Map<string, number>,
  now: number,
  repeatMs: number,
  undecided: ReadonlySet<string> = new Set()
): T[] {
  const live = new Set(candidates.map((candidate) => candidate.key))
  const isUndecided = (key: string) => [...undecided].some((prefix) => key.startsWith(prefix))
  for (const key of [...sent.keys()]) if (!live.has(key) && !isUndecided(key)) sent.delete(key)
  return candidates.filter((candidate) => {
    const at = sent.get(candidate.key)
    return at === undefined || now - at >= repeatMs
  })
}
