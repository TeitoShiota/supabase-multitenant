import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 15). Three small classes.
 *
 * 1. What a failed recreate tells the caller. The save catches the compose failure and answers 502,
 *    but it pastes the failure text into the answer. That text is compose's own output: it names host
 *    paths and, for a `.env` it cannot parse, quotes the offending line's value.
 * 2. The same failed recreate leaves the new settings on disk and in the records, but the routes
 *    write the audit entry only for a 200, so a change that the next recreate applies is not logged.
 * 3. "Outside the project" judged by a string prefix. A `COMPOSE_FILE` entry is called outside the
 *    project when its relative path starts with the two characters `..`, so a directory whose NAME
 *    starts with two dots (`..extra/`) inside the project is refused as if it were `../`.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectFindFirst: vi.fn(),
  upsert: vi.fn(),
  auditCreate: vi.fn(),
  recreate: vi.fn(),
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
vi.mock('@/lib/api-tokens', () => ({
  requirePlatformAccess: mocks.platformAccess,
  apiTokenErrorResponse: (e: { message?: string; status?: number }) =>
    Response.json({ error: e.message }, { status: e.status ?? 500 }),
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', () => ({ effectiveServiceEnv: async () => null }))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: async () => true,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'

const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const PLAIN = `services:\n  helper:\n    image: busybox\n`
const WITH_MFA_KEY = `services:\n  auth:\n    environment:\n      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 99\n`

const docker = () => path.join(mocks.dir, 'acme', 'docker')

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r15-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), 'POSTGRES_PASSWORD=keepme\n')
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.projectFind.mockReset().mockResolvedValue({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }],
  })
})
afterEach(() => fsp.rm(mocks.dir, { recursive: true, force: true }))

type Result = { ok: boolean; status?: number; error?: string }

describe('round 15: a failed recreate does not hand compose output to the caller', () => {
  // The text compose v5.8.1 prints for a `.env` with an unterminated quote, wrapped the way
  // service-groups wraps every compose failure. The value is made up.
  const COMPOSE_FAILURE =
    "docker compose up failed in docker: Command failed: docker compose up -d --no-deps auth\n" +
    "failed to read /srv/panel-data/projects/acme/docker/.env: line 4: unterminated quoted value 'made-up-value-123"

  for (const [name, save] of [
    ['MFA', () => saveMfa('p1', { maxEnrolledFactors: 3 })],
    ['provider', () => saveProvider('p1', { provider: 'github', enabled: false })],
  ] as const) {
    it(`${name} save: recreate fails -> 502 without the .env value or the host path compose printed`, async () => {
      const { ServiceGroupError } = await import('@/lib/service-groups')
      mocks.recreate.mockRejectedValue(new ServiceGroupError(COMPOSE_FAILURE))
      const r = (await save()) as Result
      expect(r).toMatchObject({ ok: false, status: 502 })
      expect(r.error ?? '').not.toContain('made-up-value-123')
      expect(r.error ?? '').not.toContain('/srv/panel-data')
    })

    it(`${name} save (control): the 502 still says the files were written and auth was not recreated`, async () => {
      const { ServiceGroupError } = await import('@/lib/service-groups')
      mocks.recreate.mockRejectedValue(new ServiceGroupError(COMPOSE_FAILURE))
      const r = (await save()) as Result
      expect(r).toMatchObject({ ok: false, status: 502 })
      expect(r.error ?? '').toMatch(/written/i)
      expect(r.error ?? '').not.toMatch(/nothing was changed/i)
    })
  }
})

describe('round 15: a save that changed the project is in the audit log, also when the recreate failed', () => {
  const ctx = { params: Promise.resolve({ id: 'acme' }) }
  const post = () =>
    new NextRequest('http://x/api/platform/projects/acme/auth/mfa', { method: 'POST', body: '{"maxEnrolledFactors":3}' })

  beforeEach(() => {
    mocks.platformAccess.mockReset().mockResolvedValue({ userId: 'u1', kind: 'token', scope: 'admin' })
    mocks.projectFindFirst.mockReset().mockResolvedValue({ id: 'p1', slug: 'acme' })
    mocks.auditCreate.mockReset().mockResolvedValue(undefined)
  })

  it('platform route: files and records written, recreate fails -> 502 and an audit entry for the write', async () => {
    const { ServiceGroupError } = await import('@/lib/service-groups')
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    mocks.recreate.mockRejectedValue(new ServiceGroupError('docker compose up failed in docker: port is already allocated'))
    const res = await POST(post(), ctx)
    expect(res.status).toBe(502)
    // The change is on disk and in the records, and the next recreate or redeploy applies it.
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(mocks.upsert).toHaveBeenCalled()
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
  })

  it('control: a refused save (400) writes nothing and is not audited', async () => {
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    const res = await POST(
      new NextRequest('http://x/api/platform/projects/acme/auth/mfa', { method: 'POST', body: '{"maxEnrolledFactors":0}' }),
      ctx
    )
    expect(res.status).toBe(400)
    expect(mocks.auditCreate).not.toHaveBeenCalled()
  })

  it('control: a save that works is audited once', async () => {
    const { POST } = await import('@/app/api/platform/projects/[id]/auth/mfa/route')
    expect((await POST(post(), ctx)).status).toBe(200)
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1)
  })
})

describe('round 15: "outside the project" is a whole path segment, not a two-character prefix', () => {
  const setup = async (dir: string, file: string, content: string) => {
    await fsp.mkdir(path.join(docker(), dir), { recursive: true })
    await fsp.writeFile(path.join(docker(), dir, file), content)
    await fsp.appendFile(path.join(docker(), '.env'), `COMPOSE_FILE=docker-compose.yml:${path.join(dir, file)}\n`)
  }

  it('a COMPOSE_FILE entry in a dir named ..extra inside the project is not "outside the project"', async () => {
    await setup('..extra', 'more.yml', PLAIN)
    const r = (await saveMfa('p1', { maxEnrolledFactors: 3 })) as Result
    expect(r.error ?? '').not.toMatch(/outside the project/i)
    expect(r).toMatchObject({ ok: true })
  })

  it('a COMPOSE_FILE entry in ..extra that sets a managed key is refused for that reason, and read', async () => {
    await setup('..extra', 'more.yml', WITH_MFA_KEY)
    const r = (await saveMfa('p1', { maxEnrolledFactors: 3 })) as Result
    expect(r).toMatchObject({ ok: false, status: 409 })
    expect(r.error ?? '').toMatch(/sets an MFA variable/i)
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('control: an entry in a normal sub dir with no managed key is saved', async () => {
    await setup('extra', 'more.yml', PLAIN)
    expect(await saveMfa('p1', { maxEnrolledFactors: 3 })).toMatchObject({ ok: true })
  })

  it('control: an entry that really is one level up is refused, nothing written', async () => {
    await fsp.writeFile(path.join(mocks.dir, 'acme', 'up.yml'), PLAIN)
    await fsp.appendFile(path.join(docker(), '.env'), `COMPOSE_FILE=docker-compose.yml:${path.join('..', 'up.yml')}\n`)
    const before = await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')
    const r = (await saveMfa('p1', { maxEnrolledFactors: 3 })) as Result
    expect(r).toMatchObject({ ok: false, status: 409 })
    expect(r.error ?? '').toMatch(/outside the project/i)
    expect(await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')).toBe(before)
    expect(mocks.recreate).not.toHaveBeenCalled()
  })
})
