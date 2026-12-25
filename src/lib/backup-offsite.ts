/**
 * The life of one backup's off-box copy.
 *
 * The state lives in the backup row's `error` column (no schema change: it is a note on a row whose
 * local backup is valid either way):
 *
 *   state       `error`                           meaning                         retried?
 *   ---------   -------------------------------   -----------------------------   --------------------
 *   none        null                              copied, or no target configured  no
 *   pending     "off-box copy pending"            written WITH `completed`; a copy  yes, once it is not
 *                                                 is owed and has not finished      running in this process
 *   failed      "off-box copy failed: ..."        the last attempt failed           yes, with backoff
 *   abandoned   "off-box copy abandoned: ..."     can never be copied (files gone,  no
 *                                                 a name the target refuses)
 *
 * Why `pending` exists: the row used to become `completed` with `error = null` and only afterwards
 * be marked on failure. A restart in that window (an rsync can run an hour) left a finished backup
 * that no retry ever looked at. Now the owed copy is written in the SAME update that completes the
 * row, so every window is covered: a restart finds `pending`, and nothing is lost.
 *
 * Events and what they do to the state are pinned, cell by cell, in tests/backup-offsite.test.ts.
 * The detail of a failure (host names, rsync output) goes to the panel log only: the row and the API
 * are read by project members, who must not learn where the platform keeps its backups.
 */

import { promises as fs } from 'fs'
import * as path from 'path'
import { prisma } from './db'
import { manifestFilePath, rolesFilePath } from './backup-dump'
import { BackupTargetConfigError, selectBackupTarget, type BackupTarget } from './backup-target'

export const OFFSITE_PENDING = 'off-box copy pending'
/** Kept under its old name: tests, the scheduler and existing rows use it. */
export const OFFSITE_ERROR_PREFIX = 'off-box copy failed'
export const OFFSITE_ABANDONED = 'off-box copy abandoned'

export type OffsiteState = 'none' | 'pending' | 'failed' | 'abandoned'

export function offsiteState(error: string | null | undefined): OffsiteState {
  if (typeof error !== 'string') return 'none'
  if (error.startsWith(OFFSITE_PENDING)) return 'pending'
  if (error.startsWith(OFFSITE_ERROR_PREFIX)) return 'failed'
  if (error.startsWith(OFFSITE_ABANDONED)) return 'abandoned'
  return 'none'
}

export interface OffsiteResult {
  target: string
  ok: boolean
  /** The copy was handed to the background and has not finished. */
  pending?: boolean
  error?: string
}

export interface OffsiteRow {
  id: string
  fileName: string
  filePath: string
  slug: string
  sidecars: boolean
}

/** Files that make up one backup set, dump first and manifest (the "complete" marker) last. */
export function backupSetFiles(fileName: string, withSidecars: boolean): string[] {
  return withSidecars
    ? [fileName, path.basename(rolesFilePath(fileName)), path.basename(manifestFilePath(fileName))]
    : [fileName]
}

function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 600)
}

async function markOffsite(id: string, error: string | null): Promise<void> {
  try {
    await prisma.projectBackup.update({ where: { id }, data: { error } })
  } catch {
    // The row may be gone (pruned meanwhile); nothing to record on.
  }
}

/**
 * What a backup that has just finished owes the off-box target. Decided BEFORE the row is
 * completed, so the answer can be written in the same update.
 */
export function planOffsite(): { mark: string | null; target: BackupTarget | null; result?: OffsiteResult } {
  try {
    const target = selectBackupTarget()
    return target ? { mark: OFFSITE_PENDING, target } : { mark: null, target: null }
  } catch (error) {
    console.error(`[backup] off-box target is misconfigured: ${errorText(error)}`)
    const message = `${OFFSITE_ERROR_PREFIX}: the off-box target is misconfigured (see the panel log)`
    return { mark: message, target: null, result: { target: 'invalid', ok: false, error: message } }
  }
}

// --- in-flight copies (this process) ---------------------------------------------------------

const inFlight = new Set<string>()
const running = new Set<Promise<unknown>>()

/** Resolves when every copy started by `startOffsiteCopy` has finished. Tests and shutdown use it. */
export async function settleOffsiteCopies(): Promise<void> {
  while (running.size > 0) await Promise.allSettled([...running])
}

/** Hand a copy to the background: the caller (an HTTP request, a scheduler pass) does not wait for rsync. */
export function startOffsiteCopy(row: OffsiteRow, target?: BackupTarget): void {
  const promise = copyBackupOffsite(row, target)
    .catch((error) => console.error(`[backup] ${row.slug}: off-box copy crashed: ${errorText(error)}`))
    .finally(() => running.delete(promise))
  running.add(promise)
}

// --- the copy itself --------------------------------------------------------------------------

/**
 * Copy a finished backup to the configured off-box target. Never throws: the local backup is valid
 * whether or not the copy worked. Returns undefined when nothing was attempted (no target, or this
 * process is already copying this row).
 */
export async function copyBackupOffsite(row: OffsiteRow, given?: BackupTarget): Promise<OffsiteResult | undefined> {
  let target: BackupTarget | null
  if (given) {
    target = given
  } else {
    const plan = planOffsite()
    if (plan.result) {
      await markOffsite(row.id, plan.mark)
      return plan.result
    }
    target = plan.target
  }
  if (!target) return undefined
  if (inFlight.has(row.id)) return undefined
  inFlight.add(row.id)
  try {
    const files = backupSetFiles(row.fileName, row.sidecars)
    const dir = path.dirname(row.filePath)
    // A set with a missing file can never be copied whole, and a manifest without its dump is a lie.
    for (const file of files) {
      if (!(await fs.stat(path.join(dir, file)).catch(() => null))) {
        console.error(`[backup] ${row.slug}: ${file} is gone, the off-box copy of ${row.fileName} is abandoned`)
        const message = `${OFFSITE_ABANDONED}: the local files are gone`
        await markOffsite(row.id, message)
        return { target: target.name, ok: false, error: message }
      }
    }
    await target.push({ slug: row.slug, dir, files })
    await markOffsite(row.id, null)
    return { target: target.name, ok: true }
  } catch (error) {
    console.error(`[backup] ${row.slug}: ${row.fileName} was not copied off-box: ${errorText(error)}`)
    // A name the target refuses is a property of this backup, not of the network: retrying forever
    // would only keep a dead row at the head of the queue.
    const message =
      error instanceof BackupTargetConfigError
        ? `${OFFSITE_ABANDONED}: this backup cannot be copied (see the panel log)`
        : `${OFFSITE_ERROR_PREFIX}: see the panel log`
    await markOffsite(row.id, message)
    return { target: target.name, ok: false, error: message }
  } finally {
    inFlight.delete(row.id)
  }
}

// --- retry ------------------------------------------------------------------------------------

const CANDIDATE_WINDOW = 500
const BACKOFF_BASE_MS = 15 * 60_000
const BACKOFF_MAX_MS = 6 * 60 * 60_000
const attempts = new Map<string, { failures: number; notBefore: number }>()

/** How long to leave a row alone after its n-th failure: 15 min, 30 min, ... capped at 6 h. */
export function offsiteBackoffMs(failures: number): number {
  return Math.min(BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1), BACKOFF_MAX_MS)
}

/** Forget in-memory retry bookkeeping (tests). */
export function resetOffsiteRetryState(): void {
  attempts.clear()
}

/** Simulate a process restart: nothing is in flight any more and nothing is remembered (tests). */
export function resetOffsiteInFlightForRestart(): void {
  inFlight.clear()
  running.clear()
  attempts.clear()
}

/**
 * Try again for every completed database backup whose off-box copy is owed (`pending`, i.e. a
 * restart interrupted it, or `failed`). Each row is isolated; a row that keeps failing backs off
 * instead of holding the head of the queue; rows already being copied by this process are left
 * alone. At most `limit` copies are attempted per pass. Returns how many succeeded. A no-op when no
 * target is configured.
 */
export async function retryOffsiteCopies(limit = 20, now: number = Date.now()): Promise<number> {
  let target: BackupTarget | null
  try {
    target = selectBackupTarget()
  } catch {
    return 0 // misconfigured: every new backup already reports it on its own row
  }
  if (!target) return 0

  const rows = await prisma.projectBackup.findMany({
    where: {
      status: 'completed',
      OR: [{ error: { startsWith: OFFSITE_PENDING } }, { error: { startsWith: OFFSITE_ERROR_PREFIX } }],
    },
    orderBy: { createdAt: 'asc' },
    take: CANDIDATE_WINDOW,
    select: { id: true, kind: true, fileName: true, filePath: true, project: { select: { slug: true } } },
  })

  const seen = new Set(rows.map((r) => r.id))
  for (const id of attempts.keys()) if (!seen.has(id)) attempts.delete(id)

  let copied = 0
  let tried = 0
  for (const row of rows) {
    if (tried >= limit) break
    if (inFlight.has(row.id)) continue
    const wait = attempts.get(row.id)
    if (wait && wait.notBefore > now) continue
    tried++
    // Only a panel-made database dump has a roles file and manifest next to it.
    const sidecars =
      row.kind === 'database' &&
      (!!(await fs.stat(manifestFilePath(row.filePath)).catch(() => null)) ||
        !!(await fs.stat(rolesFilePath(row.filePath)).catch(() => null)))
    try {
      const result = await copyBackupOffsite(
        { id: row.id, fileName: row.fileName, filePath: row.filePath, slug: row.project.slug, sidecars },
        target
      )
      if (result?.ok) {
        copied++
        attempts.delete(row.id)
      } else if (result && offsiteState(result.error) === 'abandoned') {
        attempts.delete(row.id)
      } else if (result) {
        const failures = (wait?.failures ?? 0) + 1
        attempts.set(row.id, { failures, notBefore: now + offsiteBackoffMs(failures) })
      }
    } catch (error) {
      console.error(`[backup] retry of ${row.fileName} failed: ${errorText(error)}`)
    }
  }
  return copied
}
