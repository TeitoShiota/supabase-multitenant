import type { BackupHealth, ProjectBackupSummary } from '@/lib/backup-status'

export type BadgeTone = 'ok' | 'info' | 'warn' | 'bad' | 'muted'

export interface BackupBadge {
  label: string
  tone: BadgeTone
  /** One line for a tooltip or a tile: when the last good backup was, and why it is not green. */
  detail: string
}

const TABLE: Record<BackupHealth, { label: string; tone: BadgeTone }> = {
  ok: { label: 'Backed up', tone: 'ok' },
  running: { label: 'Backing up', tone: 'info' },
  stale: { label: 'Backup overdue', tone: 'warn' },
  offsite_failed: { label: 'Off-box copy failed', tone: 'warn' },
  failed: { label: 'Backup failed', tone: 'bad' },
  none: { label: 'No backups yet', tone: 'muted' },
}

export function formatBackupTime(value: string | null | undefined): string {
  if (value === null || value === undefined) return 'never'
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return 'unknown'
  // Fixed locale and zone: server-rendered and client-rendered text must agree, or React warns.
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC'
}

/** What to show for a project's backup summary. Unknown or missing never reads as healthy. */
export function backupBadge(summary: ProjectBackupSummary | null | undefined): BackupBadge {
  const entry = summary && Object.prototype.hasOwnProperty.call(TABLE, summary.health) ? TABLE[summary.health] : null
  if (!summary || !entry) return { ...TABLE.none, detail: 'No backup has been taken yet.' }

  const database = summary.database
  const last = `Last good database backup: ${formatBackupTime(database?.lastCompletedAt ?? null)}.`
  const reasons = [database?.lastError, summary.storage?.lastError].filter(
    (v): v is string => typeof v === 'string' && v.length > 0
  )
  return { ...entry, detail: reasons.length > 0 ? `${reasons.join(' ')} ${last}` : last }
}
