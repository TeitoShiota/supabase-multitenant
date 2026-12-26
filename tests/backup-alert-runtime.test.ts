import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  projects: [] as Array<{ id: string; slug: string }>,
  summaries: new Map<string, unknown>(),
  sends: [] as Array<Array<{ key: string; slug: string }>>,
  sendResult: { delivered: true, webhook: 'ok', email: 'off' } as Record<string, unknown>,
  sendThrows: false,
  config: {
    webhookUrl: 'https://hooks.example.test/x',
    webhookFormat: 'json',
    emailTo: [] as string[],
    repeatMs: 24 * 3600_000,
    problems: [] as string[],
  },
}))

vi.mock('@/lib/db', () => ({
  prisma: { project: { findMany: vi.fn(async () => h.projects) } },
}))
vi.mock('@/lib/backup-health', () => ({
  backupIntervalMs: () => 24 * 3600_000,
  loadBackupSummaries: vi.fn(async (ids: string[]) => new Map(ids.map((id) => [id, h.summaries.get(id)]))),
}))
vi.mock('@/lib/backup-alerts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/backup-alerts')>()),
  parseAlertConfig: () => h.config,
  sendBackupAlerts: vi.fn(async (alerts: Array<{ key: string; slug: string }>) => {
    if (h.sendThrows) throw new Error('boom')
    h.sends.push(alerts)
    return h.sendResult
  }),
}))

import { alertPass, resetAlertStateForTests } from '../src/lib/backup-alert-runtime'

const failedSummary = {
  health: 'failed',
  database: {
    state: 'failed',
    lastCompletedAt: null,
    lastAttemptAt: '2026-12-26T00:00:00.000Z',
    lastAttemptStatus: 'failed',
    lastError: 'pg_dump exit 1',
  },
  storage: null,
}
const okSummary = {
  health: 'ok',
  database: { state: 'ok', lastCompletedAt: 'x', lastAttemptAt: 'x', lastAttemptStatus: 'completed', lastError: null },
  storage: null,
}

const HOUR = 3600_000
const T0 = Date.parse('2026-12-26T12:00:00Z')

beforeEach(() => {
  resetAlertStateForTests()
  h.projects = [
    { id: 'p1', slug: 'one' },
    { id: 'p2', slug: 'two' },
  ]
  h.summaries = new Map<string, unknown>([
    ['p1', failedSummary],
    ['p2', okSummary],
  ])
  h.sends = []
  h.sendResult = { delivered: true, webhook: 'ok', email: 'off' }
  h.sendThrows = false
  h.config.webhookUrl = 'https://hooks.example.test/x'
  h.config.emailTo = []
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  vi.spyOn(console, 'log').mockImplementation(() => undefined)
})

describe('alertPass', () => {
  it('sends one batch with only the failing project', async () => {
    const r = await alertPass(T0)
    expect(h.sends).toHaveLength(1)
    expect(h.sends[0].map((a) => a.slug)).toEqual(['one'])
    expect(r).toEqual({ candidates: 1, sent: 1 })
  })

  it('is silent when nothing is configured, and does not even query', async () => {
    h.config.webhookUrl = null as never
    const r = await alertPass(T0)
    expect(h.sends).toHaveLength(0)
    expect(r).toEqual({ candidates: 0, sent: 0 })
  })

  it('does not repeat inside the window, repeats after it', async () => {
    await alertPass(T0)
    await alertPass(T0 + HOUR)
    expect(h.sends).toHaveLength(1)
    await alertPass(T0 + 24 * HOUR)
    expect(h.sends).toHaveLength(2)
  })

  it('a failed delivery is not recorded as sent: the next pass tries again at once', async () => {
    h.sendResult = { delivered: false, webhook: 'failed', email: 'off' }
    await alertPass(T0)
    h.sendResult = { delivered: true, webhook: 'ok', email: 'off' }
    await alertPass(T0 + 15 * 60_000)
    expect(h.sends).toHaveLength(2)
    await alertPass(T0 + 30 * 60_000)
    expect(h.sends).toHaveLength(2)
  })

  it('a thrown send error is contained: the pass resolves and the key is retried', async () => {
    h.sendThrows = true
    await expect(alertPass(T0)).resolves.toEqual({ candidates: 1, sent: 0 })
    h.sendThrows = false
    await alertPass(T0 + 60_000)
    expect(h.sends).toHaveLength(1)
  })

  it('recovery then a new failure alerts again without waiting out the old window', async () => {
    await alertPass(T0)
    h.summaries.set('p1', okSummary)
    await alertPass(T0 + HOUR)
    h.summaries.set('p1', failedSummary)
    await alertPass(T0 + 2 * HOUR)
    expect(h.sends).toHaveLength(2)
  })

  it('two overlapping passes send once', async () => {
    await Promise.all([alertPass(T0), alertPass(T0)])
    expect(h.sends).toHaveLength(1)
  })

  it('a project whose summary cannot be read is skipped, the others are still judged', async () => {
    h.summaries.set('p2', undefined)
    h.summaries.set('p1', failedSummary)
    const r = await alertPass(T0)
    expect(r.candidates).toBe(1)
  })
})

describe('alert memory is shared by every copy of the module (review F1)', () => {
  it('a second module instance (another Next bundle) does not repeat what the first sent', async () => {
    await alertPass(T0)
    expect(h.sends).toHaveLength(1)

    vi.resetModules()
    const second = await import('../src/lib/backup-alert-runtime')
    expect(second.alertPass).not.toBe(alertPass)
    await second.alertPass(T0 + 60_000)
    expect(h.sends).toHaveLength(1)
  })

  it('an overlapping pass in another instance joins the one in flight', async () => {
    vi.resetModules()
    const second = await import('../src/lib/backup-alert-runtime')
    await Promise.all([alertPass(T0), second.alertPass(T0)])
    expect(h.sends).toHaveLength(1)
  })

  it('the reset helper of one instance clears the memory of all', async () => {
    await alertPass(T0)
    vi.resetModules()
    const second = await import('../src/lib/backup-alert-runtime')
    second.resetAlertStateForTests()
    await alertPass(T0 + 60_000)
    expect(h.sends).toHaveLength(2)
  })
})

describe('failures that leave no row still page (review F2)', () => {
  const staleSummary = {
    health: 'stale',
    database: { state: 'stale', lastCompletedAt: '2026-12-01T00:00:00.000Z', lastAttemptAt: '2026-12-01T00:00:00.000Z', lastAttemptStatus: 'completed', lastError: null },
    storage: null,
  }
  const noneSummary = { health: 'none', database: null, storage: null }

  it('a stale project is announced once, then quiet inside the window', async () => {
    h.summaries.set('p1', staleSummary)
    await alertPass(T0)
    expect(h.sends).toHaveLength(1)
    expect(h.sends[0].map((a) => a.key)).toEqual(['p1:database:backup_stale'])
    await alertPass(T0 + HOUR)
    expect(h.sends).toHaveLength(1)
  })

  it('an old active project with no backup is announced; a young one is not', async () => {
    h.summaries.set('p1', noneSummary)
    h.projects = [{ id: 'p1', slug: 'one', createdAt: new Date(T0 - 90 * 24 * HOUR) } as never, { id: 'p2', slug: 'two' }]
    await alertPass(T0)
    expect(h.sends[0].map((a) => a.key)).toEqual(['p1:database:backup_missing'])

    h.sends = []
    resetAlertStateForTests()
    h.projects = [{ id: 'p1', slug: 'one', createdAt: new Date(T0 - HOUR) } as never]
    await alertPass(T0)
    expect(h.sends).toHaveLength(0)
  })

  it('stale then a completed backup then stale again alerts again at once', async () => {
    h.summaries.set('p1', staleSummary)
    await alertPass(T0)
    h.summaries.set('p1', okSummary)
    await alertPass(T0 + HOUR)
    h.summaries.set('p1', staleSummary)
    await alertPass(T0 + 2 * HOUR)
    expect(h.sends).toHaveLength(2)
  })
})
