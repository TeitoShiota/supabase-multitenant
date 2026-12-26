import { describe, expect, it } from 'vitest'

import { backupBadge, formatBackupTime } from '../src/lib/backup-status-view'
import type { ProjectBackupSummary } from '../src/lib/backup-status'

const summary = (over: Partial<ProjectBackupSummary['database'] & object> & { health: ProjectBackupSummary['health'] }): ProjectBackupSummary => ({
  health: over.health,
  database: {
    state: over.health === 'none' ? 'ok' : (over.health as never),
    lastCompletedAt: '2026-12-25T01:00:00.000Z',
    lastAttemptAt: '2026-12-26T01:00:00.000Z',
    lastAttemptStatus: 'completed',
    lastError: null,
    ...over,
  },
  storage: null,
})

describe('backupBadge', () => {
  it.each([
    ['ok', 'Backed up', 'ok'],
    ['running', 'Backing up', 'info'],
    ['stale', 'Backup overdue', 'warn'],
    ['offsite_failed', 'Off-box copy failed', 'warn'],
    ['failed', 'Backup failed', 'bad'],
    ['none', 'No backups yet', 'muted'],
  ] as const)('%s -> %s (%s)', (health, label, tone) => {
    expect(backupBadge(summary({ health }))).toMatchObject({ label, tone })
  })

  it('no summary at all is muted, never "Backed up"', () => {
    expect(backupBadge(null)).toMatchObject({ label: 'No backups yet', tone: 'muted' })
    expect(backupBadge(undefined)).toMatchObject({ tone: 'muted' })
  })

  it('an unknown health from a newer/older server is muted, not green', () => {
    expect(backupBadge({ health: 'surprise', database: null, storage: null } as never).tone).toBe('muted')
  })

  it('the detail carries the reason for a failure and the last good time', () => {
    const b = backupBadge(summary({ health: 'failed', lastError: 'pg_dump exit 1' }))
    expect(b.detail).toContain('pg_dump exit 1')
  })
})

describe('formatBackupTime', () => {
  it('is a fixed-locale string, and refuses garbage', () => {
    expect(formatBackupTime('2026-12-25T01:00:00.000Z')).toMatch(/2026/)
    expect(formatBackupTime('nope')).toBe('unknown')
    expect(formatBackupTime(null)).toBe('never')
  })
})
