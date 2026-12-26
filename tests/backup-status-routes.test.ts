import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  requireProjectPermission: vi.fn(),
  requirePlatformAccess: vi.fn(),
  projects: [] as Array<Record<string, unknown>>,
  summaries: new Map<string, unknown>(),
  loaded: [] as string[][],
  config: { webhookUrl: 'https://hooks.example.test/x', webhookFormat: 'json', emailTo: [] as string[], repeatMs: 1, problems: [] as string[] },
  sendResult: { delivered: true, webhook: 'ok', email: 'off' } as Record<string, unknown>,
  sends: 0,
}))

class ApiTokenError extends Error {
  constructor(message: string, readonly status = 401) {
    super(message)
  }
}

vi.mock('@/lib/access', () => ({ requireProjectPermission: h.requireProjectPermission }))
vi.mock('@/lib/api-tokens', () => ({
  requirePlatformAccess: h.requirePlatformAccess,
  apiTokenErrorResponse: (e: unknown) =>
    Response.json({ error: (e as Error).message }, { status: e instanceof ApiTokenError ? e.status : 500 }),
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: {
      findMany: vi.fn(async () => h.projects),
      findFirst: vi.fn(async () => h.projects[0] ?? null),
    },
  },
}))
vi.mock('@/lib/backup', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/backup')>()),
  listBackups: vi.fn(async () => []),
  backupFootprint: vi.fn(async () => 0),
}))
vi.mock('@/lib/backup-health', () => ({
  backupIntervalMs: () => 24 * 3600_000,
  loadBackupSummaries: vi.fn(async (ids: string[]) => {
    h.loaded.push(ids)
    return new Map(ids.map((id) => [id, h.summaries.get(id) ?? { health: 'none', database: null, storage: null }]))
  }),
}))
vi.mock('@/lib/backup-alerts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/backup-alerts')>()),
  parseAlertConfig: () => h.config,
  sendBackupAlerts: vi.fn(async () => {
    h.sends += 1
    return h.sendResult
  }),
}))

import { GET as tenantList } from '../src/app/api/projects/[id]/backups/route'
import { GET as platformList } from '../src/app/api/platform/projects/[id]/backups/route'
import { GET as statusAll } from '../src/app/api/platform/backups/status/route'
import { POST as alertTest } from '../src/app/api/platform/backups/alert-test/route'
import { resetAlertTestCooldownForTests } from '../src/lib/backup-alert-test'

const req = (method = 'GET') => new Request('http://panel.test/x', { method }) as never
const ctx = (id: string) => ({ params: Promise.resolve({ id }) })

const failed = {
  health: 'failed',
  database: { state: 'failed', lastCompletedAt: null, lastAttemptAt: 'x', lastAttemptStatus: 'failed', lastError: 'pg_dump exit 1' },
  storage: null,
}

beforeEach(() => {
  vi.clearAllMocks()
  h.loaded = []
  h.sends = 0
  h.projects = [{ id: 'p1', slug: 'one', name: 'One', organizationId: 'o1', status: 'active' }]
  h.summaries = new Map([['p1', failed]])
  h.config.webhookUrl = 'https://hooks.example.test/x'
  h.config.emailTo = []
  h.sendResult = { delivered: true, webhook: 'ok', email: 'off' }
  resetAlertTestCooldownForTests()
})

describe('GET /api/projects/[id]/backups carries the status of THAT project only', () => {
  it('adds status for the authorised project id', async () => {
    h.requireProjectPermission.mockResolvedValue({ project: { id: 'p1', slug: 'one' }, session: {} })
    const res = await tenantList(req(), ctx('p1'))
    const body = await res.json()
    expect(body.status.health).toBe('failed')
    expect(h.loaded).toEqual([['p1']])
  })

  it('a refused caller gets the refusal, no status and no query', async () => {
    h.requireProjectPermission.mockResolvedValue({ response: Response.json({ error: 'Forbidden' }, { status: 403 }) })
    const res = await tenantList(req(), ctx('p1'))
    expect(res.status).toBe(403)
    expect(h.loaded).toEqual([])
  })

  it('the id used is the authorised project, not a spoofed path value', async () => {
    h.requireProjectPermission.mockResolvedValue({ project: { id: 'p1', slug: 'one' }, session: {} })
    await tenantList(req(), ctx('someone-elses-project'))
    expect(h.loaded).toEqual([['p1']])
  })
})

describe('GET /api/platform/projects/[id]/backups', () => {
  it('adds status, and refuses an unusable token before any query', async () => {
    h.requirePlatformAccess.mockRejectedValueOnce(new ApiTokenError('revoked', 403))
    expect((await platformList(req(), ctx('p1'))).status).toBe(403)
    expect(h.loaded).toEqual([])
    h.requirePlatformAccess.mockResolvedValueOnce({ scope: 'read' })
    const ok = await (await platformList(req(), ctx('p1'))).json()
    expect(ok.status.health).toBe('failed')
  })
})

describe('GET /api/platform/backups/status', () => {
  it('401/403 without platform access, and no project is read', async () => {
    h.requirePlatformAccess.mockRejectedValueOnce(new ApiTokenError('Sign in', 401))
    expect((await statusAll(req())).status).toBe(401)
    expect(h.loaded).toEqual([])
  })

  it('lists every project with its summary, and nothing about files', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'read' })
    h.projects = [
      { id: 'p1', slug: 'one', name: 'One', organizationId: 'o1', status: 'active' },
      { id: 'p2', slug: 'two', name: 'Two', organizationId: 'o2', status: 'active' },
    ]
    const body = await (await statusAll(req())).json()
    expect(body.projects.map((p: { slug: string }) => p.slug)).toEqual(['one', 'two'])
    expect(body.projects[0].backup.health).toBe('failed')
    expect(body.projects[1].backup.health).toBe('none')
    expect(JSON.stringify(body)).not.toMatch(/filePath|fileName|sha256/)
    expect(body.alerting).toEqual({ webhook: true, email: false })
    expect(JSON.stringify(body)).not.toContain('hooks.example.test')
  })
})

describe('POST /api/platform/backups/alert-test', () => {
  it('needs admin scope: a read token is refused and nothing is sent', async () => {
    h.requirePlatformAccess.mockRejectedValueOnce(new ApiTokenError('scope', 403))
    expect((await alertTest(req('POST'))).status).toBe(403)
    expect(h.sends).toBe(0)
    expect(h.requirePlatformAccess).toHaveBeenCalledWith(expect.anything(), 'admin')
  })

  it('409 when no channel is configured, without sending', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'admin' })
    h.config.webhookUrl = null as never
    const res = await alertTest(req('POST'))
    expect(res.status).toBe(409)
    expect(h.sends).toBe(0)
  })

  it('sends one synthetic message and reports per-channel outcome, never the URL', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'admin' })
    const res = await alertTest(req('POST'))
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body).toEqual({ delivered: true, webhook: 'ok', email: 'off' })
    expect(h.sends).toBe(1)
  })

  it('a failed delivery is a 502, not a 200', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'admin' })
    h.sendResult = { delivered: false, webhook: 'failed', email: 'off' }
    expect((await alertTest(req('POST'))).status).toBe(502)
  })

  it('a second call inside the cooldown is a 429 and sends nothing', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'admin' })
    await alertTest(req('POST'))
    const second = await alertTest(req('POST'))
    expect(second.status).toBe(429)
    expect(h.sends).toBe(1)
  })

  it('concurrent calls send once', async () => {
    h.requirePlatformAccess.mockResolvedValue({ scope: 'admin' })
    const results = await Promise.all([alertTest(req('POST')), alertTest(req('POST')), alertTest(req('POST'))])
    expect(results.map((r) => r.status).sort()).toEqual([200, 429, 429])
    expect(h.sends).toBe(1)
  })
})
