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

import { OFFSITE_ABANDONED, OFFSITE_ERROR_PREFIX } from './backup-offsite'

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

/** Error text goes to a browser and to chat: one line, bounded, with credentials scrubbed. */
export function sanitizeBackupError(value: string | null | undefined): string | null {
  if (typeof value !== 'string' || value.length === 0) return null
  const cleaned = value
    .slice(-4 * MAX_ERROR_CHARS)
    .replace(URL_CREDENTIALS, '$1***@')
    .replace(AUTH_SCHEME, '$1 ***')
    .replace(SECRET_ASSIGNMENT, '$1$2=***')
    .replace(JWT_SHAPE, '***')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
  if (cleaned.length === 0) return null
  return cleaned.length > MAX_ERROR_CHARS ? `${cleaned.slice(0, MAX_ERROR_CHARS - 1)}…` : cleaned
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
  } else if (newestCompleted && offsiteBroken(newestCompleted.row.error)) {
    state = 'offsite_failed'
    error = sanitizeBackupError(newestCompleted.row.error)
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

export type AlertReason = 'backup_failed' | 'offsite_failed'

export interface AlertCandidate {
  /** Stable identity of the problem: project + kind + reason. */
  key: string
  projectId: string
  slug: string
  kind: BackupStateKind
  reason: AlertReason
  error: string | null
  lastCompletedAt: string | null
  lastAttemptAt: string
}

/** Only failures page someone: a stale or stopped project is on the dashboard, not in chat. */
export function alertCandidates(
  projects: Array<{ projectId: string; slug: string; summary: ProjectBackupSummary }>
): AlertCandidate[] {
  const out: AlertCandidate[] = []
  for (const { projectId, slug, summary } of projects) {
    for (const kind of BACKUP_STATE_KINDS) {
      const item = summary[kind]
      if (!item) continue
      const reason: AlertReason | null =
        item.state === 'failed' ? 'backup_failed' : item.state === 'offsite_failed' ? 'offsite_failed' : null
      if (!reason) continue
      out.push({
        key: `${projectId}:${kind}:${reason}`,
        projectId,
        slug,
        kind,
        reason,
        error: item.lastError,
        lastCompletedAt: item.lastCompletedAt,
        lastAttemptAt: item.lastAttemptAt,
      })
    }
  }
  return out
}

/**
 * Which candidates are owed a message now. `sent` maps a key to the time of its last message; keys
 * whose problem is gone are dropped from it, so the next failure of that project alerts at once
 * instead of waiting out the repeat window of an old one.
 */
export function dueAlerts<T extends { key: string }>(
  candidates: T[],
  sent: Map<string, number>,
  now: number,
  repeatMs: number
): T[] {
  const live = new Set(candidates.map((candidate) => candidate.key))
  for (const key of [...sent.keys()]) if (!live.has(key)) sent.delete(key)
  return candidates.filter((candidate) => {
    const at = sent.get(candidate.key)
    return at === undefined || now - at >= repeatMs
  })
}
