import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { prisma } from '@/lib/db'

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
    vi.mocked(prisma.project.findMany).mockClear()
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

  it('scheduler disabled (host cron mode), no cron at all: the alert timer still runs over 72 h', async () => {
    process.env.BACKUP_SCHEDULER_DISABLED = '1'
    const { startBackupSchedulerOnce } = await import('../src/lib/backup-scheduler-runtime')
    const stop = startBackupSchedulerOnce()
    expect(stop).toBeTypeOf('function')
    await vi.advanceTimersByTimeAsync(72 * 60 * 60 * 1000)
    // every 15 minutes: 288 ticks plus the early one
    expect(alertPass.mock.calls.length).toBeGreaterThanOrEqual(280)
    stop?.()
    const n = alertPass.mock.calls.length
    await vi.advanceTimersByTimeAsync(60 * 60 * 1000)
    expect(alertPass.mock.calls.length).toBe(n)
  })

  it('scheduler disabled: backups are not started, only alerts', async () => {
    process.env.BACKUP_SCHEDULER_DISABLED = '1'
    const { startBackupSchedulerOnce } = await import('../src/lib/backup-scheduler-runtime')
    const stop = startBackupSchedulerOnce()
    await vi.advanceTimersByTimeAsync(60 * 60 * 1000)
    expect(prisma.project.findMany).not.toHaveBeenCalled()
    expect(alertPass).toHaveBeenCalled()
    stop?.()
  })

  it('no double timer: the alert timer started separately and then the scheduler', async () => {
    const mod = await import('../src/lib/backup-scheduler-runtime')
    const stopAlerts = mod.startBackupAlertTimerOnce()
    const stop = mod.startBackupSchedulerOnce()
    expect(mod.startBackupAlertTimerOnce()).toBeNull()
    await vi.advanceTimersByTimeAsync(61 * 60 * 1000)
    // 15 min ticks for 61 min plus the early one is 5 calls from one timer; 10 would mean two
    expect(alertPass.mock.calls.length).toBeLessThanOrEqual(5)
    expect(alertPass.mock.calls.length).toBeGreaterThanOrEqual(4)
    stop?.()
    stopAlerts?.()
  })

  it('scheduler started twice: still one alert timer', async () => {
    const mod = await import('../src/lib/backup-scheduler-runtime')
    const stop = mod.startBackupSchedulerOnce()
    mod.startBackupSchedulerOnce()
    await vi.advanceTimersByTimeAsync(61 * 60 * 1000)
    expect(alertPass.mock.calls.length).toBeLessThanOrEqual(5)
    stop?.()
  })
})
