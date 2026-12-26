/**
 * Reads the backup rows the status summary needs. The only module that joins `project_backups` to
 * `summarizeProjectBackups`; routes and pages call it with project ids they have ALREADY
 * authorised, so what a caller may see is decided before this runs.
 */

import { prisma } from '@/lib/db'
import { DEFAULT_BACKUP_INTERVAL_HOURS } from '@/lib/backup-scheduler'
import { summarizeProjectBackups, type BackupStatusRow, type ProjectBackupSummary } from '@/lib/backup-status'

/** The schedule interval, read the same way the scheduler reads it. */
export function backupIntervalMs(env: Record<string, string | undefined> = process.env): number {
  const hours = Number(env.BACKUP_INTERVAL_HOURS?.trim() ?? '')
  return (Number.isFinite(hours) && hours > 0 ? hours : DEFAULT_BACKUP_INTERVAL_HOURS) * 60 * 60 * 1000
}

/**
 * One summary per requested project (`none` when it has no backups).
 *
 * One query, bounded by (project x kind x status): `distinct` keeps the newest row of each, which is
 * all the summary needs (the newest attempt, the newest completed, the newest failed). File names
 * and paths are not selected: they are not part of a status and not every viewer may see them.
 */
export async function loadBackupSummaries(
  projectIds: string[],
  options: { now?: number; intervalMs?: number } = {}
): Promise<Map<string, ProjectBackupSummary>> {
  const ids = [...new Set(projectIds)]
  const out = new Map<string, ProjectBackupSummary>()
  if (ids.length === 0) return out

  const now = options.now ?? Date.now()
  const intervalMs = options.intervalMs ?? backupIntervalMs()

  const rows = (await prisma.projectBackup.findMany({
    where: { projectId: { in: ids } },
    distinct: ['projectId', 'kind', 'status'],
    orderBy: { createdAt: 'desc' },
    select: { id: true, projectId: true, kind: true, status: true, error: true, createdAt: true },
  })) as BackupStatusRow[]

  const byProject = new Map<string, BackupStatusRow[]>(ids.map((id) => [id, []]))
  // A row of a project that was not asked for is dropped here, whatever the store returned.
  for (const row of rows) byProject.get(row.projectId)?.push(row)
  for (const id of ids) {
    out.set(id, summarizeProjectBackups(byProject.get(id) ?? [], { now, intervalMs }))
  }
  return out
}
