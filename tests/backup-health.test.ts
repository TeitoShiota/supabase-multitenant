import { beforeEach, describe, expect, it, vi } from 'vitest'

interface FindManyArgs {
  where: { projectId: { in: string[] } }
  distinct?: string[]
  orderBy?: Record<string, string>
  select: Record<string, boolean>
}

const h = vi.hoisted(() => ({
  rows: [] as Array<Record<string, unknown>>,
  calls: [] as FindManyArgs[],
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    projectBackup: {
      findMany: vi.fn(async (args: FindManyArgs) => {
        h.calls.push(args)
        const ids: string[] = args.where.projectId.in
        return h.rows.filter((r) => ids.includes(r.projectId as string))
      }),
    },
  },
}))

import { backupIntervalMs, loadBackupSummaries } from '../src/lib/backup-health'

const HOUR = 3600_000
const NOW = Date.parse('2026-12-26T12:00:00Z')
const at = (ageMs: number) => new Date(NOW - ageMs)

beforeEach(() => {
  h.rows = []
  h.calls = []
})

describe('loadBackupSummaries', () => {
  it('asks for the newest row per project, kind and status only, for the given projects only', async () => {
    await loadBackupSummaries(['p1', 'p2'], { now: NOW, intervalMs: 24 * HOUR })
    expect(h.calls).toHaveLength(1)
    const q = h.calls[0]
    expect(q.where.projectId).toEqual({ in: ['p1', 'p2'] })
    expect(q.distinct).toEqual(['projectId', 'kind', 'status'])
    expect(q.orderBy).toEqual({ createdAt: 'desc' })
    // never the file path or file name: the summary is shown to people without file access
    expect(Object.keys(q.select).sort()).toEqual(['createdAt', 'error', 'id', 'kind', 'projectId', 'status'])
  })

  it('does not query for an empty list', async () => {
    const m = await loadBackupSummaries([], { now: NOW, intervalMs: 24 * HOUR })
    expect(m.size).toBe(0)
    expect(h.calls).toHaveLength(0)
  })

  it('every requested project gets a summary, "none" when it has no rows', async () => {
    const m = await loadBackupSummaries(['p1', 'p2'], { now: NOW, intervalMs: 24 * HOUR })
    expect(m.get('p1')?.health).toBe('none')
    expect(m.get('p2')?.health).toBe('none')
  })

  it("one project's failure never shows up in another project's summary", async () => {
    h.rows = [
      { id: 'a', projectId: 'p1', kind: 'database', status: 'failed', error: 'boom p1', createdAt: at(HOUR) },
      { id: 'b', projectId: 'p2', kind: 'database', status: 'completed', error: null, createdAt: at(HOUR) },
    ]
    const m = await loadBackupSummaries(['p1', 'p2'], { now: NOW, intervalMs: 24 * HOUR })
    expect(m.get('p1')?.health).toBe('failed')
    expect(m.get('p2')?.health).toBe('ok')
    expect(JSON.stringify(m.get('p2'))).not.toContain('boom p1')
  })

  it('a row of a project that was not asked for is ignored even if the store returns it', async () => {
    h.rows = [{ id: 'z', projectId: 'other', kind: 'database', status: 'failed', error: 'x', createdAt: at(HOUR) }]
    const { prisma } = await import('@/lib/db')
    vi.mocked(prisma.projectBackup.findMany).mockResolvedValueOnce(h.rows as never)
    const m = await loadBackupSummaries(['p1'], { now: NOW, intervalMs: 24 * HOUR })
    expect([...m.keys()]).toEqual(['p1'])
    expect(m.get('p1')?.health).toBe('none')
  })

  it('combines the newest failed row with the newest completed one', async () => {
    h.rows = [
      { id: 'f', projectId: 'p1', kind: 'database', status: 'failed', error: 'late failure', createdAt: at(HOUR) },
      { id: 'c', projectId: 'p1', kind: 'database', status: 'completed', error: null, createdAt: at(30 * HOUR) },
    ]
    const s = (await loadBackupSummaries(['p1'], { now: NOW, intervalMs: 24 * HOUR })).get('p1')
    expect(s?.health).toBe('failed')
    expect(s?.database?.lastCompletedAt).toBe(at(30 * HOUR).toISOString())
  })
})

describe('backupIntervalMs', () => {
  it('defaults to 24 h', () => expect(backupIntervalMs({})).toBe(24 * HOUR))
  it('reads BACKUP_INTERVAL_HOURS', () => expect(backupIntervalMs({ BACKUP_INTERVAL_HOURS: '6' })).toBe(6 * HOUR))
  it.each(['0', '-5', 'abc', 'Infinity', '', '   '])('falls back for %j', (v) => {
    expect(backupIntervalMs({ BACKUP_INTERVAL_HOURS: v })).toBe(24 * HOUR)
  })
})
