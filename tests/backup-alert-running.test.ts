import { describe, expect, it } from 'vitest'

import {
  alertCandidates,
  dueAlerts,
  summarizeProjectBackups,
  undecidedKeyPrefixes,
  type BackupStatusRow,
} from '../src/lib/backup-status'

/**
 * Class: a state with no verdict (an attempt still running) must neither alert nor read as a
 * recovery. Review R2-F2: the scheduler retries a failing project hourly; a pass that sees the
 * retry in flight used to forget the failure, and the next pass announced it again.
 *
 * The simulation runs the same steps as backup-alert-runtime.ts, on real summaries.
 */
const HOUR = 3600_000
const MIN = 60_000
const T0 = Date.parse('2026-12-26T00:00:00Z')

type Attempt = { start: number; end: number; outcome: 'failed' | 'completed' }

function simulate(opts: { intervalMs: number; lastCompletedAgoMs: number | null; repeatMs: number; hours: number }) {
  const sent = new Map<string, number>()
  const messages: Array<{ t: number; keys: string[] }> = []
  // An attempt every hour that fails after 20 minutes; the passes look every 10 minutes.
  const attempts: Attempt[] = []
  for (let h = 0; h < opts.hours; h++) attempts.push({ start: T0 + h * HOUR, end: T0 + h * HOUR + 20 * MIN, outcome: 'failed' })

  for (let t = T0; t < T0 + opts.hours * HOUR; t += 10 * MIN) {
    const rows: BackupStatusRow[] = []
    if (opts.lastCompletedAgoMs !== null) {
      rows.push({
        id: 'c',
        projectId: 'p',
        kind: 'database',
        status: 'completed',
        error: null,
        createdAt: new Date(T0 - opts.lastCompletedAgoMs),
      })
    }
    attempts.forEach((a, i) => {
      if (a.start > t) return
      rows.push({
        id: `a${i}`,
        projectId: 'p',
        kind: 'database',
        status: t < a.end ? 'running' : a.outcome,
        error: t < a.end ? null : 'pg_dump exit 1',
        createdAt: new Date(a.start),
      })
    })
    const summary = summarizeProjectBackups(rows, { now: t, intervalMs: opts.intervalMs })
    const projects = [{ projectId: 'p', slug: 'p', createdAt: T0 - 4000 * HOUR, summary }]
    const candidates = alertCandidates(projects, { now: t, intervalMs: opts.intervalMs })
    const due = dueAlerts(candidates, sent, t, opts.repeatMs, undecidedKeyPrefixes(projects))
    if (due.length) {
      messages.push({ t, keys: due.map((d) => d.key) })
      for (const d of due) sent.set(d.key, t)
    }
  }
  return messages
}

describe('a retry in flight is no verdict (review R2-F2)', () => {
  it('hourly failing retries, last completed backup recent: 1 message in 6 h (was 6)', () => {
    expect(simulate({ intervalMs: 24 * HOUR, lastCompletedAgoMs: 2 * HOUR, repeatMs: 24 * HOUR, hours: 6 })).toHaveLength(1)
  })

  it('hourly failing retries, last completed backup older than 2x the interval: 1 message in 6 h (was 12)', () => {
    const messages = simulate({ intervalMs: 6 * HOUR, lastCompletedAgoMs: 30 * HOUR, repeatMs: 24 * HOUR, hours: 6 })
    expect(messages).toHaveLength(1)
    // one state per kind: failed wins over stale, and neither key is evicted while a retry runs
    expect(messages[0].keys).toEqual(['p:database:backup_failed'])
  })

  it('same two cases over 24 h with a 24 h window: still 1 message', () => {
    expect(simulate({ intervalMs: 24 * HOUR, lastCompletedAgoMs: 2 * HOUR, repeatMs: 24 * HOUR, hours: 24 })).toHaveLength(1)
    expect(simulate({ intervalMs: 6 * HOUR, lastCompletedAgoMs: 30 * HOUR, repeatMs: 24 * HOUR, hours: 24 })).toHaveLength(1)
  })

  it('a project that was never backed up and whose first attempts are running is not announced twice', () => {
    expect(simulate({ intervalMs: 24 * HOUR, lastCompletedAgoMs: null, repeatMs: 24 * HOUR, hours: 6 })).toHaveLength(1)
  })
})

describe('dueAlerts: undecided prefixes', () => {
  const key = (reason: string) => `p1:database:${reason}`
  const c = (reason: string) => ({ key: key(reason) })

  it('keeps the memory of a key under an undecided prefix, drops the others', () => {
    const sent = new Map<string, number>([
      [key('backup_failed'), T0],
      [key('backup_stale'), T0],
      ['p1:storage:backup_failed', T0],
      ['p2:database:backup_failed', T0],
    ])
    dueAlerts([], sent, T0 + HOUR, 24 * HOUR, new Set(['p1:database:']))
    expect([...sent.keys()].sort()).toEqual([key('backup_failed'), key('backup_stale')].sort())
  })

  it('a decided success afterwards forgets the key as before', () => {
    const sent = new Map<string, number>([[key('backup_failed'), T0]])
    dueAlerts([], sent, T0 + HOUR, 24 * HOUR, new Set(['p1:database:']))
    dueAlerts([], sent, T0 + 2 * HOUR, 24 * HOUR, new Set())
    expect(sent.size).toBe(0)
  })

  it('an undecided prefix never silences a candidate that is due', () => {
    expect(dueAlerts([c('backup_failed')], new Map(), T0, 24 * HOUR, new Set(['p1:database:']))).toHaveLength(1)
  })

  it('a prefix does not match another project whose id starts the same way', () => {
    const sent = new Map<string, number>([['p10:database:backup_failed', T0]])
    dueAlerts([], sent, T0 + HOUR, 24 * HOUR, new Set(['p1:database:']))
    expect(sent.size).toBe(0)
  })
})
