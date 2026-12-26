/**
 * Turns backup state into messages. One pass: judge every active project, send what is due, and
 * remember only what was actually delivered, so a webhook that was down is retried on the next
 * pass instead of being silenced for a day.
 *
 * Called at the end of every scheduler pass and of a manual/cron run. In-memory memory of what was
 * sent means a panel restart may repeat a message about a problem that is still there; that is
 * the safe direction (a repeat, never a silence).
 *
 * The memory and the in-flight pass live in `processState`, not in module variables: the scheduler
 * (instrumentation bundle) and the run route are separate copies of this module, and each would
 * otherwise announce the same failure once.
 */

import { prisma } from '@/lib/db'
import { processState } from '@/lib/process-state'
import { loadBackupSummaries, backupIntervalMs } from '@/lib/backup-health'
import { alertingConfigured, parseAlertConfig, sendBackupAlerts } from '@/lib/backup-alerts'
import { alertCandidates, dueAlerts, undecidedKeyPrefixes } from '@/lib/backup-status'

type PassResult = { candidates: number; sent: number }

const state = processState('backup-alerts', () => ({
  sent: new Map<string, number>(),
  running: null as Promise<PassResult> | null,
  configReported: false,
}))

export function resetAlertStateForTests(): void {
  state.sent.clear()
  state.running = null
  state.configReported = false
}

async function runPass(now: number): Promise<PassResult> {
  const { sent } = state
  const config = parseAlertConfig()
  if (!state.configReported) {
    state.configReported = true
    for (const problem of config.problems) console.error(`[backup-alerts] ${problem}`)
  }
  if (!alertingConfigured(config)) return { candidates: 0, sent: 0 }

  const projects = await prisma.project.findMany({
    where: { status: 'active' },
    select: { id: true, slug: true, createdAt: true },
  })
  const intervalMs = backupIntervalMs()
  const summaries = await loadBackupSummaries(
    projects.map((p) => p.id),
    { now, intervalMs }
  )
  const alertProjects = projects.flatMap((p) => {
    const summary = summaries.get(p.id)
    return summary ? [{ projectId: p.id, slug: p.slug, createdAt: p.createdAt, summary }] : []
  })
  const candidates = alertCandidates(alertProjects, { now, intervalMs })
  // No verdict this pass: a kind mid-attempt, or a project whose summary could not be read. What
  // was announced about them is remembered, not forgotten as if it had recovered.
  const undecided = undecidedKeyPrefixes(alertProjects)
  for (const p of projects) if (!summaries.get(p.id)) undecided.add(`${p.id}:`)
  const due = dueAlerts(candidates, sent, now, config.repeatMs, undecided)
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
export async function alertPass(now: number = Date.now()): Promise<PassResult> {
  if (state.running) return state.running
  state.running = runPass(now)
    .catch((error) => {
      console.error(`[backup-alerts] pass failed: ${error instanceof Error ? error.name : 'unknown error'}`)
      return { candidates: 0, sent: 0 }
    })
    .finally(() => {
      state.running = null
    })
  return state.running
}
