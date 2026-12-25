import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 17), on the merge of this branch with the current base.
 *
 * The base gained a guard that every compose call passes first. Its refusal is a `DataPathError`,
 * and the compose wrapper re-throws it as it is, not as a `ServiceGroupError`. The save decides
 * "the settings were written" from the TYPE of the error the recreate threw, so a refusal at the
 * recreate (after the files and the records were written) leaves the save as a bare throw: the
 * routes answer a plain 500 and no audit entry records the write.
 *
 * Class: whether a save wrote is a fact about what the save did, not about which error came next.
 * One cell per route for the guard's error, and one for any other error.
 *
 * The guard module only exists on the base, so it is loaded by name at run time: on the branch alone
 * these cases fail on the import, on the merge they fail on the behaviour.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectFindFirst: vi.fn(),
  upsert: vi.fn(),
  auditCreate: vi.fn(),
  recordAudit: vi.fn(),
  requirePerm: vi.fn(),
  recreate: vi.fn(),
  isUp: vi.fn(),
  platformAccess: vi.fn(),
  dir: '',
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind, findFirst: mocks.projectFindFirst },
    projectEnvVar: { upsert: mocks.upsert },
    auditLog: { create: mocks.auditCreate },
    $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}))
vi.mock('@/lib/access', () => ({
  requireProjectPermission: mocks.requirePerm,
  recordAudit: mocks.recordAudit,
}))
vi.mock('@/lib/api-tokens', () => ({
  requirePlatformAccess: mocks.platformAccess,
  apiTokenErrorResponse: (e: { message?: string; status?: number }) =>
    Response.json({ error: e.message }, { status: e.status ?? 500 }),
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', () => ({ effectiveServiceEnv: async () => null }))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: mocks.isUp,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const docker = () => path.join(mocks.dir, 'acme', 'docker')
const envFile = () => fsp.readFile(path.join(docker(), '.env'), 'utf8')

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r17-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), 'POSTGRES_PASSWORD=keepme\n')
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.isUp.mockReset().mockResolvedValue(true)
  mocks.auditCreate.mockReset().mockResolvedValue(undefined)
  mocks.recordAudit.mockReset().mockResolvedValue(undefined)
  mocks.projectFind.mockReset().mockResolvedValue({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }],
  })
  mocks.projectFindFirst.mockReset().mockResolvedValue({ id: 'p1', slug: 'acme' })
  mocks.requirePerm.mockReset().mockResolvedValue({
    project: { id: 'p1', organizationId: 'o1' },
    session: { user: { id: 'u1', email: 'dev@example.test' } },
  })
  mocks.platformAccess.mockReset().mockResolvedValue({ userId: 'u1', kind: 'token', scope: 'admin' })
})
afterEach(() => fsp.rm(mocks.dir, { recursive: true, force: true }))

const ctx = { params: Promise.resolve({ id: 'p1' }) }
const req = (url: string, body: unknown) => new NextRequest(url, { method: 'POST', body: JSON.stringify(body) })
const MFA_BODY = { maxEnrolledFactors: 3 }
const PROVIDER_BODY = { provider: 'github', enabled: true, clientId: 'cid-r17', secret: 'sec-r17' }

/** The guard's refusal, as the compose wrapper lets it through. Loaded by name: see the file comment. */
async function guardRefusal(): Promise<Error> {
  const guardModule = '@/lib/data-path-guard'
  const { DataPathError } = (await import(/* @vite-ignore */ guardModule)) as {
    DataPathError: new (message: string) => Error
  }
  return new DataPathError('the host daemon could not be asked about the data directory (Docker API timed out)')
}

describe('round 17: a guard refusal at the recreate, after the save wrote', () => {
  it('panel MFA route: not a 200, and one audit entry for the write', async () => {
    mocks.recreate.mockRejectedValue(await guardRefusal())
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({
      action: 'project.auth_mfa_write',
      targetId: 'p1',
      metadata: { recreateFailed: true },
    })
  })

  it('platform MFA route: not a 200, and one audit entry for the write', async () => {
    mocks.recreate.mockRejectedValue(await guardRefusal())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    expect(mocks.auditCreate.mock.calls[0][0].data).toMatchObject({
      action: 'project.auth_mfa_write',
      metadata: { recreateFailed: true },
    })
  })

  it('panel providers route: not a 200, and one audit entry without the secret', async () => {
    mocks.recreate.mockRejectedValue(await guardRefusal())
    const { POST } = await import('@/app/api/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_EXTERNAL_GITHUB_ENABLED=true')
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    const entry = mocks.recordAudit.mock.calls[0][0]
    expect(entry).toMatchObject({ action: 'project.auth_provider_write', metadata: { recreateFailed: true } })
    expect(JSON.stringify(entry)).not.toContain('sec-r17')
  })

  it('platform providers route: not a 200, and one audit entry without the secret', async () => {
    mocks.recreate.mockRejectedValue(await guardRefusal())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_EXTERNAL_GITHUB_ENABLED=true')
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    const entry = mocks.auditCreate.mock.calls[0][0].data
    expect(entry).toMatchObject({ action: 'project.auth_provider_write', metadata: { recreateFailed: true } })
    expect(JSON.stringify(entry)).not.toContain('sec-r17')
  })
})

describe('round 17: the same for any other error the recreate throws after the write', () => {
  it('panel MFA route: an unexpected error after the write is still audited as a write', async () => {
    mocks.recreate.mockRejectedValue(new TypeError('unexpected'))
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({ metadata: { recreateFailed: true } })
  })

  it('platform providers route: an unexpected error after the write is still audited as a write', async () => {
    mocks.recreate.mockRejectedValue(new TypeError('unexpected'))
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    expect(await envFile()).toContain('GOTRUE_EXTERNAL_GITHUB_ENABLED=true')
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
    expect(mocks.auditCreate.mock.calls[0][0].data).toMatchObject({ metadata: { recreateFailed: true } })
  })
})

describe('round 17: an error thrown inside the save never reaches a platform caller as text', () => {
  // Made-up value and the project's host path, the two things the round-15 rule keeps out of an answer.
  const LEAK_VALUE = 'r17-made-up-value-41ab'
  const internal = () => new Error(`could not check ${docker()}: bind source '${LEAK_VALUE}' is not visible`)

  it('platform providers route: the 5xx body has neither the host path nor the value', async () => {
    mocks.recreate.mockRejectedValue(internal())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/providers/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/providers', PROVIDER_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    const text = await res.text()
    expect(text).not.toContain(LEAK_VALUE)
    expect(text).not.toContain(mocks.dir)
  })

  it('control, platform MFA route: the 5xx body has neither', async () => {
    mocks.recreate.mockRejectedValue(internal())
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/platform/projects/acme/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBeGreaterThanOrEqual(500)
    const text = await res.text()
    expect(text).not.toContain(LEAK_VALUE)
    expect(text).not.toContain(mocks.dir)
  })
})

describe('round 17: controls', () => {
  it('a refusal before the first write changes nothing and is not audited (MFA and provider)', async () => {
    mocks.isUp.mockRejectedValue(new Error('refused before any write'))
    const mfa = await import('@/app/api/projects/[id]/auth/mfa/route')
    const providers = await import('@/app/api/projects/[id]/auth/providers/route')
    const a = await mfa.POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    const b = await providers.POST(req('http://x/api/projects/p1/auth/providers', PROVIDER_BODY), ctx)
    expect(a.status).toBeGreaterThanOrEqual(400)
    expect(b.status).toBeGreaterThanOrEqual(400)
    expect(await envFile()).toBe('POSTGRES_PASSWORD=keepme\n')
    expect(await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')).toBe(COMPOSE)
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(mocks.recordAudit).not.toHaveBeenCalled()
  })

  it('a save that works is audited once, without recreateFailed', async () => {
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const res = await POST(req('http://x/api/projects/p1/auth/mfa', MFA_BODY), ctx)
    expect(res.status).toBe(200)
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1)
    expect(mocks.recordAudit.mock.calls[0][0].metadata).not.toHaveProperty('recreateFailed')
  })
})
