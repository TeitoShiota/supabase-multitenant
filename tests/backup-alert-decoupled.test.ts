import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Class: the alert pass depends on a failure-prone step. A dump has no timeout (live: pg_dump waits
 * behind a tenant's lock), so an alert pass queued behind the backup loop never runs and nobody is
 * told. Review R3-F1. The alert pass must run on its own, whatever the backups are doing.
 */
const alertPass = vi.fn(async () => ({ candidates: 0, sent: 0 }))

vi.mock('@/lib/backup-alert-runtime', () => ({ alertPass: (...a: unknown[]) => alertPass(...(a as [])) }))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findMany: vi.fn(async () => [{ id: 'hung', slug: 'hung' }]) },
    projectBackup: { groupBy: vi.fn(async () => []) },
  },
}))
vi.mock('@/lib/api-auth', () => ({ getSession: vi.fn(async () => ({ user: { id: 'u' } })) }))
vi.mock('@/lib/backup', () => ({
  BackupNotReadyError: class extends Error {},
  DEFAULT_RETENTION: 7,
  createDatabaseBackup: vi.fn(() => new Promise(() => {})), // never resolves
  createStorageBackup: vi.fn(() => new Promise(() => {})),
  pruneBackups: vi.fn(async () => []),
  retryOffsiteCopies: vi.fn(async () => 0),
}))

describe('alert pass is independent of the backup loop', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.resetModules()
    alertPass.mockClear()
    delete process.env.BACKUP_SCHEDULER_DISABLED
    delete process.env.BACKUP_CHECK_MINUTES
    delete process.env.BACKUP_INTERVAL_HOURS
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('scheduler: one dump never resolves, the alert pass still runs on every tick', async () => {
    const { startBackupSchedulerOnce } = await import('../src/lib/backup-scheduler-runtime')
    const stop = startBackupSchedulerOnce()
    expect(stop).toBeTypeOf('function')
    // 9 ticks of 15 minutes (2 h 15 min), the first backup pass starts at 2 min and hangs.
    await vi.advanceTimersByTimeAsync(9 * 15 * 60 * 1000)
    expect(alertPass.mock.calls.length).toBeGreaterThanOrEqual(8)
    stop?.()
  })

  it('scheduler: the alert timer stops with the scheduler', async () => {
    const { startBackupSchedulerOnce } = await import('../src/lib/backup-scheduler-runtime')
    const stop = startBackupSchedulerOnce()
    await vi.advanceTimersByTimeAsync(31 * 60 * 1000)
    stop?.()
    const n = alertPass.mock.calls.length
    await vi.advanceTimersByTimeAsync(2 * 60 * 60 * 1000)
    expect(alertPass.mock.calls.length).toBe(n)
  })

  it('scheduler: an alert pass that throws does not kill the timer', async () => {
    alertPass.mockRejectedValueOnce(new Error('boom'))
    const { startBackupSchedulerOnce } = await import('../src/lib/backup-scheduler-runtime')
    const stop = startBackupSchedulerOnce()
    await vi.advanceTimersByTimeAsync(61 * 60 * 1000)
    expect(alertPass.mock.calls.length).toBeGreaterThanOrEqual(3)
    stop?.()
  })

  it('run route: the alert pass starts before the backup loop, so a hung dump cannot hold it back', async () => {
    const { POST } = await import('../src/app/api/system/backups/run/route')
    const request = new Request('http://localhost/api/system/backups/run', { method: 'POST', body: '{}' })
    void POST(request as never) // never settles: the dump hangs
    await vi.advanceTimersByTimeAsync(1000)
    expect(alertPass).toHaveBeenCalledTimes(1)
  })
})
