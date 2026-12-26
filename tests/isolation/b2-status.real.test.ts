import { beforeEach, describe, expect, it } from 'vitest'
import { prisma } from '@/lib/db'
import { loadBackupSummaries } from '@/lib/backup-health'
import { seedWorld, type World } from './fixture'

/**
 * Real Postgres: the status summary is built from one `distinct` + `orderBy` query, which only a
 * real database can prove. Also: one tenant's backups never reach another tenant's summary.
 */
const HOUR = 3600_000
const NOW = Date.parse('2026-12-26T12:00:00Z')

let w: World

async function row(projectId: string, kind: string, status: string, ageMs: number, error: string | null = null) {
  return prisma.projectBackup.create({
    data: {
      projectId,
      kind,
      status,
      error,
      fileName: `f-${Math.random().toString(36).slice(2)}.dump`,
      filePath: `/nonexistent/${Math.random().toString(36).slice(2)}`,
      sizeBytes: BigInt(1),
      createdAt: new Date(NOW - ageMs),
    },
  })
}

beforeEach(async () => {
  w = await seedWorld()
  await prisma.projectBackup.deleteMany({})
})

describe('loadBackupSummaries against a real database', () => {
  it('newest completed + newest failed per project, many rows behind them', async () => {
    for (let i = 0; i < 30; i++) await row(w.A.project.id, 'database', 'completed', (40 + i) * HOUR)
    await row(w.A.project.id, 'database', 'completed', 2 * HOUR)
    await row(w.A.project.id, 'database', 'failed', 1 * HOUR, 'pg_dump exit 1')
    const s = (await loadBackupSummaries([w.A.project.id], { now: NOW, intervalMs: 24 * HOUR })).get(w.A.project.id)
    expect(s?.health).toBe('failed')
    expect(s?.database?.lastCompletedAt).toBe(new Date(NOW - 2 * HOUR).toISOString())
  })

  it('a later success clears an older failure', async () => {
    await row(w.A.project.id, 'database', 'failed', 5 * HOUR, 'old failure')
    await row(w.A.project.id, 'database', 'completed', 1 * HOUR)
    const s = (await loadBackupSummaries([w.A.project.id], { now: NOW, intervalMs: 24 * HOUR })).get(w.A.project.id)
    expect(s?.health).toBe('ok')
  })

  it('tenant B failure text never reaches tenant A', async () => {
    await row(w.A.project.id, 'database', 'completed', 1 * HOUR)
    await row(w.B.project.id, 'database', 'failed', 1 * HOUR, 'SECRET-CANARY-B')
    const m = await loadBackupSummaries([w.A.project.id], { now: NOW, intervalMs: 24 * HOUR })
    expect([...m.keys()]).toEqual([w.A.project.id])
    expect(JSON.stringify([...m.values()])).not.toContain('SECRET-CANARY-B')
  })

  it('no rows at all is "none"', async () => {
    const s = (await loadBackupSummaries([w.A.project.id], { now: NOW, intervalMs: 24 * HOUR })).get(w.A.project.id)
    expect(s?.health).toBe('none')
  })
})
