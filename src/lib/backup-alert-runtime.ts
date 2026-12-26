/**
 * Turns backup state into messages. One pass: judge every active project, send what is due, and
 * remember only what was actually delivered, so a webhook that was down is retried on the next
 * pass instead of being silenced for a day.
 *
 * Called at the end of every scheduler pass and of a manual/cron run. In-memory memory of what was
 * sent means a panel restart may repeat a message about a problem that is still there; that is
 * the safe direction (a repeat, never a silence).
 */

import { prisma } from '@/lib/db'
import { loadBackupSummaries, backupIntervalMs } from '@/lib/backup-health'
import { alertingConfigured, parseAlertConfig, sendBackupAlerts } from '@/lib/backup-alerts'
import { alertCandidates, dueAlerts } from '@/lib/backup-status'

const sent = new Map<string, number>()
let running: Promise<{ candidates: number; sent: number }> | null = null
let configReported = false

export function resetAlertStateForTests(): void {
  sent.clear()
  running = null
  configReported = false
}

async function runPass(now: number): Promise<{ candidates: number; sent: number }> {
  const config = parseAlertConfig()
  if (!configReported) {
    configReported = true
    for (const problem of config.problems) console.error(`[backup-alerts] ${problem}`)
  }
  if (!alertingConfigured(config)) return { candidates: 0, sent: 0 }

  const projects = await prisma.project.findMany({ where: { status: 'active' }, select: { id: true, slug: true } })
  const summaries = await loadBackupSummaries(
    projects.map((p) => p.id),
    { now, intervalMs: backupIntervalMs() }
  )
  const candidates = alertCandidates(
    projects.flatMap((p) => {
      const summary = summaries.get(p.id)
      return summary ? [{ projectId: p.id, slug: p.slug, summary }] : []
    })
  )
  const due = dueAlerts(candidates, sent, now, config.repeatMs)
  if (due.length === 0) return { candidates: candidates.length, sent: 0 }

  try {
    const result = await sendBackupAlerts(due, { config, now: new Date(now) })
    if (result.delivered) {
      for (const alert of due) sent.set(alert.key, now)
      console.log(`[backup-alerts] told about ${due.length} backup problem(s)`)
      return { candidates: candidates.length, sent: due.length }
    }
  } catch (error) {
    console.error(`[backup-alerts] send crashed: ${error instanceof Error ? error.name : 'unknown error'}`)
  }
  return { candidates: candidates.length, sent: 0 }
}

/** Never throws: an alerting problem must not fail or delay the backup pass that called it. */
export async function alertPass(now: number = Date.now()): Promise<{ candidates: number; sent: number }> {
  if (running) return running
  running = runPass(now)
    .catch((error) => {
      console.error(`[backup-alerts] pass failed: ${error instanceof Error ? error.name : 'unknown error'}`)
      return { candidates: 0, sent: 0 }
    })
    .finally(() => {
      running = null
    })
  return running
}
