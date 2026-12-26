import type { ProjectBackupSummary } from '@/lib/backup-status'
import { backupBadge, type BadgeTone } from '@/lib/backup-status-view'

const TONE: Record<BadgeTone, string> = {
  ok: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  info: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  warn: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  bad: 'border-red-500/40 bg-red-500/10 text-red-300',
  muted: 'border-border bg-surface-2 text-muted-foreground',
}

/** The last backup state of a project as a small pill; the detail is the tooltip. */
export function BackupStatusBadge({ summary }: { summary: ProjectBackupSummary | null | undefined }) {
  const badge = backupBadge(summary)
  return (
    <span
      title={badge.detail}
      data-backup-health={summary?.health ?? 'none'}
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${TONE[badge.tone]}`}
    >
      {badge.label}
    </span>
  )
}
