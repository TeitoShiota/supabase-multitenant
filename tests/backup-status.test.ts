import { describe, expect, it } from 'vitest'

import {
  MAX_ERROR_CHARS,
  RUNNING_TIMEOUT_MS,
  STALE_FACTOR,
  alertCandidates,
  dueAlerts,
  sanitizeBackupError,
  summarizeProjectBackups,
  type BackupStatusRow,
} from '../src/lib/backup-status'

const HOUR = 60 * 60 * 1000
const NOW = Date.parse('2026-12-26T12:00:00Z')
const INTERVAL = 24 * HOUR

let seq = 0
function row(over: Partial<BackupStatusRow> & { ageMs: number }): BackupStatusRow {
  const { ageMs, ...rest } = over
  seq += 1
  return {
    id: `b${seq}`,
    projectId: 'p1',
    kind: 'database',
    status: 'completed',
    error: null,
    createdAt: new Date(NOW - ageMs),
    ...rest,
  }
}

const summarize = (rows: BackupStatusRow[]) =>
  summarizeProjectBackups(rows, { now: NOW, intervalMs: INTERVAL })

describe('summarizeProjectBackups: one project, state x event', () => {
  it('no rows at all is "none"', () => {
    expect(summarize([]).health).toBe('none')
  })

  it('a recent completed backup is ok and carries its time', () => {
    const s = summarize([row({ ageMs: 2 * HOUR })])
    expect(s.health).toBe('ok')
    expect(s.database?.lastCompletedAt).toBe(new Date(NOW - 2 * HOUR).toISOString())
    expect(s.database?.lastAttemptStatus).toBe('completed')
  })

  it('a failed newest attempt is failed even when an older one completed', () => {
    const s = summarize([row({ ageMs: 30 * 60_000, status: 'failed', error: 'pg_dump exit 1' }), row({ ageMs: 5 * HOUR })])
    expect(s.health).toBe('failed')
    expect(s.database?.lastError).toBe('pg_dump exit 1')
    expect(s.database?.lastCompletedAt).toBe(new Date(NOW - 5 * HOUR).toISOString())
  })

  it('a completed backup after a failure clears the failure', () => {
    const s = summarize([row({ ageMs: HOUR }), row({ ageMs: 3 * HOUR, status: 'failed', error: 'x' })])
    expect(s.health).toBe('ok')
  })

  it('the order of the input rows does not matter', () => {
    const rows = [row({ ageMs: HOUR }), row({ ageMs: 3 * HOUR, status: 'failed', error: 'x' })]
    expect(summarize([...rows].reverse()).health).toBe(summarize(rows).health)
  })

  it('a young running row is running, an old one is an interrupted failure', () => {
    expect(summarize([row({ ageMs: 60_000, status: 'running' })]).health).toBe('running')
    const stuck = summarize([row({ ageMs: RUNNING_TIMEOUT_MS + 1, status: 'running' })])
    expect(stuck.health).toBe('failed')
    expect(stuck.database?.lastError).toMatch(/did not finish/i)
  })

  it('a running row exactly at the timeout is still treated as stuck', () => {
    expect(summarize([row({ ageMs: RUNNING_TIMEOUT_MS, status: 'running' })]).health).toBe('failed')
  })

  it('a completed row whose off-box copy failed or was abandoned is offsite_failed', () => {
    for (const error of ['off-box copy failed: see the panel log', 'off-box copy abandoned: the local files are gone']) {
      expect(summarize([row({ ageMs: HOUR, error })]).health).toBe('offsite_failed')
    }
  })

  it('a pending off-box copy and an unrelated error text are not failures', () => {
    expect(summarize([row({ ageMs: HOUR, error: 'off-box copy pending' })]).health).toBe('ok')
    expect(summarize([row({ ageMs: HOUR, error: 'some note' })]).health).toBe('ok')
  })

  it('no completed backup inside STALE_FACTOR x interval is stale (database only)', () => {
    expect(summarize([row({ ageMs: STALE_FACTOR * INTERVAL - 1 })]).health).toBe('ok')
    expect(summarize([row({ ageMs: STALE_FACTOR * INTERVAL + 1 })]).health).toBe('stale')
    // a manual storage archive is optional and never goes stale
    expect(summarize([row({ ageMs: 90 * 24 * HOUR, kind: 'storage' })]).health).toBe('ok')
  })

  it('failed beats offsite_failed beats stale beats running beats ok', () => {
    const failedStorage = row({ ageMs: HOUR, kind: 'storage', status: 'failed', error: 'tar exit 2' })
    const offsiteDb = row({ ageMs: 2 * HOUR, error: 'off-box copy failed: see the panel log' })
    expect(summarize([failedStorage, offsiteDb]).health).toBe('failed')
    expect(summarize([offsiteDb]).health).toBe('offsite_failed')
  })

  it('database and storage are judged separately', () => {
    const s = summarize([
      row({ ageMs: HOUR }),
      row({ ageMs: 10 * 60_000, kind: 'storage', status: 'failed', error: 'storage volume not found' }),
    ])
    expect(s.database?.state).toBe('ok')
    expect(s.storage?.state).toBe('failed')
    expect(s.health).toBe('failed')
  })

  it('ignores a row of an unknown kind or status instead of trusting it', () => {
    const s = summarize([
      row({ ageMs: HOUR, kind: 'weird' }),
      row({ ageMs: HOUR, status: 'weird' }),
    ])
    expect(s.health).toBe('none')
  })

  it('never exposes row ids, file paths or other projects: the summary is plain data', () => {
    const s = summarize([row({ ageMs: HOUR })])
    expect(Object.keys(s).sort()).toEqual(['database', 'health', 'storage'])
  })

  it('clamps an error to a bounded single line without control characters', () => {
    const s = summarize([row({ ageMs: HOUR, status: 'failed', error: `a\r\nb\u0000${'x'.repeat(5000)}` })])
    const err = s.database?.lastError ?? ''
    expect(err.length).toBeLessThanOrEqual(300)
    expect(err).not.toMatch(/[\r\n\u0000]/)
  })

  it('redacts connection strings and password assignments from the shown error', () => {
    const s = summarize([
      row({
        ageMs: HOUR,
        status: 'failed',
        error: 'could not connect postgres://admin:hunter2@db:5432/x PGPASSWORD=hunter3 password=hunter4',
      }),
    ])
    expect(s.database?.lastError).not.toMatch(/hunter/)
  })
})

describe('alertCandidates and dueAlerts', () => {
  const failed = summarize([row({ ageMs: HOUR, status: 'failed', error: 'pg_dump exit 1' })])
  const offsite = summarize([row({ ageMs: HOUR, error: 'off-box copy failed: see the panel log' })])
  const ok = summarize([row({ ageMs: HOUR })])
  const stale = summarize([row({ ageMs: 50 * HOUR })])
  const projects = (m: Record<string, ReturnType<typeof summarize>>) =>
    Object.entries(m).map(([projectId, summary]) => ({ projectId, slug: `slug-${projectId}`, summary }))

  it('alerts for failed and offsite_failed, not for ok, stale, running or none', () => {
    const c = alertCandidates(projects({ a: failed, b: offsite, c: ok, d: stale, e: summarize([]) }))
    expect(c.map((x) => `${x.slug}:${x.kind}:${x.reason}`).sort()).toEqual([
      'slug-a:database:backup_failed',
      'slug-b:database:offsite_failed',
    ])
  })

  it('an alert of one project never carries another project id or slug', () => {
    const [a] = alertCandidates(projects({ a: failed }))
    expect(a.projectId).toBe('a')
    expect(a.slug).toBe('slug-a')
  })

  it('sends once, stays quiet inside the repeat window, repeats after it', () => {
    const c = alertCandidates(projects({ a: failed }))
    const sent = new Map<string, number>()
    expect(dueAlerts(c, sent, NOW, 24 * HOUR)).toHaveLength(1)
    sent.set(c[0].key, NOW)
    expect(dueAlerts(c, sent, NOW + HOUR, 24 * HOUR)).toHaveLength(0)
    expect(dueAlerts(c, sent, NOW + 24 * HOUR, 24 * HOUR)).toHaveLength(1)
  })

  it('forgets a key whose problem went away, so a new failure alerts again at once', () => {
    const c = alertCandidates(projects({ a: failed }))
    const sent = new Map<string, number>([[c[0].key, NOW]])
    dueAlerts([], sent, NOW + HOUR, 24 * HOUR)
    expect(sent.size).toBe(0)
    expect(dueAlerts(c, sent, NOW + 2 * HOUR, 24 * HOUR)).toHaveLength(1)
  })
})

describe('sanitizeBackupError: what is stored never leaves unscrubbed', () => {
  const clean = (v: string) => sanitizeBackupError(v) ?? ''

  it.each([
    ['postgresql://postgres:hunter2@db.internal:5432/app', 'hunter2'],
    ['rsync failed: ssh://backup:s3cr3t-pw@pbs.internal/vol', 's3cr3t-pw'],
    ['https://user:tok_abc123@example.test/x', 'tok_abc123'],
    ['PGPASSWORD=hunter2 pg_dump failed', 'hunter2'],
    ['POSTGRES_PASSWORD: hunter2', 'hunter2'],
    ['api_key=AKIA1234567890 rejected', 'AKIA1234567890'],
    ['Authorization: Bearer abc.def.ghi', 'abc.def.ghi'],
    ['x-backup-token: tok-live-777', 'tok-live-777'],
    ['{"password":"hunter2","host":"db"}', 'hunter2'],
    ['{"apiKey": "sk-live-999"}', 'sk-live-999'],
    ["--password='hunter2 with space' failed", 'hunter2'],
    ['SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiJ9.payload.sig', 'eyJhbGciOiJIUzI1NiJ9'],
    ['request failed with eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2ln for the project', 'eyJyb2xlIjoic2VydmljZV9yb2xlIn0'],
  ])('scrubs the secret in %j', (input, secret) => {
    expect(clean(input)).not.toContain(secret)
  })

  it('keeps the useful part of the message', () => {
    expect(clean('pg_dump: error: connection to server failed')).toBe('pg_dump: error: connection to server failed')
  })

  it('one line, bounded, control characters gone', () => {
    const out = clean('line one\r\nline two\u0000\u001b[31m red\u007f')
    expect(out).not.toMatch(/[\r\n\u0000-\u001f\u007f]/)
    const huge = clean('x'.repeat(1_000_000))
    expect(huge.length).toBeLessThanOrEqual(MAX_ERROR_CHARS)
  })

  it('does not run away on hostile input (no catastrophic backtracking)', () => {
    const started = Date.now()
    clean('password' + '='.repeat(50_000) + ' ' + 'a'.repeat(50_000))
    clean('a'.repeat(200_000) + '://' + 'b'.repeat(200_000))
    expect(Date.now() - started).toBeLessThan(1000)
  })

  it('null, empty and non-strings are null', () => {
    expect(sanitizeBackupError(null)).toBeNull()
    expect(sanitizeBackupError('')).toBeNull()
    expect(sanitizeBackupError('   \n  ')).toBeNull()
    expect(sanitizeBackupError(42 as never)).toBeNull()
  })
})
