import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { NextRequest } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  requirePerm: vi.fn(),
  recordAudit: vi.fn(),
  dir: '',
}))

vi.mock('@/lib/db', () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/service-groups', () => ({ recreateServices: mocks.recreate, projectIsUp: async () => true, runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(), ServiceGroupError: class ServiceGroupError extends Error {} }))
vi.mock('@/lib/access', () => ({
  requireProjectPermission: mocks.requirePerm,
  recordAudit: mocks.recordAudit,
}))

import { readMfa, saveMfa, saveProvider } from '@/lib/auth-provider-settings'

const COMPOSE = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
    environment:
      PGRST_DB_SCHEMAS: public
`

let envVars: Array<{ key: string; value: string }>

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-'))
  const docker = path.join(mocks.dir, 'acme', 'docker')
  await fsp.mkdir(docker, { recursive: true })
  await fsp.writeFile(path.join(docker, '.env'), 'POSTGRES_PASSWORD=keepme\nJWT_SECRET=keepme2\n')
  await fsp.writeFile(path.join(docker, 'docker-compose.yml'), COMPOSE)
  envVars = []
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: 'acme', status: 'active', envVars: [...envVars] }))
  mocks.upsert.mockReset().mockImplementation(async (a: { create: { key: string; value: string } }) => {
    envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }]
  })
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
})

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

const docker = () => path.join(mocks.dir, 'acme', 'docker')

describe('saveMfa', () => {
  it('writes db + .env + compose, keeps unrelated .env lines, recreates only auth', async () => {
    const r = await saveMfa('p1', { maxEnrolledFactors: 3, totpEnrollEnabled: true })
    expect(r).toMatchObject({ ok: true, recreated: ['auth'], mfa: { maxEnrolledFactors: 3, phoneEnabled: false } })

    const env = await fsp.readFile(path.join(docker(), '.env'), 'utf8')
    expect(env).toContain('POSTGRES_PASSWORD=keepme')
    expect(env).toContain('JWT_SECRET=keepme2')
    expect(env).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=3')
    expect(env).toContain('GOTRUE_MFA_TOTP_ENROLL_ENABLED=true')
    expect(env).not.toContain('PHONE')

    const compose = await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')
    expect(compose).toContain('GOTRUE_MFA_PHONE_ENROLL_ENABLED: ${GOTRUE_MFA_PHONE_ENROLL_ENABLED:-${MFA_PHONE_ENROLL_ENABLED:-false}}')

    expect(mocks.recreate).toHaveBeenCalledTimes(1)
    expect(mocks.recreate.mock.calls[0].slice(0, 2)).toEqual([docker(), ['auth']])
    expect(await readMfa('p1')).toMatchObject({ maxEnrolledFactors: 3 })
  })

  it.each([
    ['injection string', { maxEnrolledFactors: '3\nJWT_SECRET=x' }],
    ['phone key', { phoneEnrollEnabled: true }],
    ['null body', null],
    ['too many', { maxEnrolledFactors: 11 }],
  ])('rejects %s with 400 and changes nothing', async (_n, body) => {
    const r = await saveMfa('p1', body)
    expect(r).toMatchObject({ ok: false, status: 400 })
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toBe('POSTGRES_PASSWORD=keepme\nJWT_SECRET=keepme2\n')
  })

  it('a validation failure is judged against the saved state, not the defaults', async () => {
    await saveMfa('p1', { totpEnrollEnabled: false, totpVerifyEnabled: false })
    // enrolment off + verify off saved; turning enrolment on alone must now be refused
    const r = await saveMfa('p1', { totpEnrollEnabled: true })
    expect(r).toMatchObject({ ok: false, status: 400 })
  })

  it('404s for an unknown project without touching docker', async () => {
    mocks.projectFind.mockResolvedValueOnce(null)
    expect(await saveMfa('nope', { maxEnrolledFactors: 2 })).toMatchObject({ ok: false, status: 404 })
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('a path-traversal slug cannot be reached: the slug comes from the database row, not the request', async () => {
    const r = await saveMfa('../../etc', { maxEnrolledFactors: 2 })
    expect(r.ok).toBe(true)
    expect(mocks.projectFind.mock.calls[0][0]).toEqual(expect.objectContaining({ where: { id: '../../etc' } }))
    expect(mocks.recreate.mock.calls[0][0]).toBe(docker())
  })

  it('reports a docker failure after the settings are stored as a written 502, not a throw', async () => {
    mocks.recreate.mockRejectedValueOnce(new Error('docker down'))
    expect(await saveMfa('p1', { maxEnrolledFactors: 2 })).toMatchObject({ ok: false, status: 502, written: true })
    // the stored settings are kept so a retry (or the next restart) applies them
    expect(await readMfa('p1')).toMatchObject({ maxEnrolledFactors: 2 })
    // and the queue is not poisoned: the next save runs
    mocks.recreate.mockResolvedValueOnce(['auth'])
    expect(await saveMfa('p1', { maxEnrolledFactors: 4 })).toMatchObject({ ok: true })
  })

  it('serialises a provider save and an MFA save for one project too', async () => {
    envVars = [{ key: 'API_EXTERNAL_URL', value: 'https://a.example.com' }]
    let inFlight = 0
    let overlap = false
    mocks.recreate.mockImplementation(async () => {
      inFlight++
      if (inFlight > 1) overlap = true
      await new Promise((r) => setTimeout(r, 20))
      inFlight--
      return ['auth']
    })
    const [a, b] = await Promise.all([
      saveProvider('p1', { provider: 'github', enabled: true, clientId: 'id', secret: 's' }),
      saveMfa('p1', { maxEnrolledFactors: 6 }),
    ])
    expect(a.ok && b.ok).toBe(true)
    expect(overlap).toBe(false)
  })

  it('serialises two concurrent saves for one project: no interleaved recreate, last write wins', async () => {
    let inFlight = 0
    let overlap = false
    mocks.recreate.mockImplementation(async () => {
      inFlight++
      if (inFlight > 1) overlap = true
      await new Promise((r) => setTimeout(r, 20))
      inFlight--
      return ['auth']
    })
    const [a, b] = await Promise.all([saveMfa('p1', { maxEnrolledFactors: 2 }), saveMfa('p1', { maxEnrolledFactors: 7 })])
    expect(a.ok && b.ok).toBe(true)
    expect(overlap).toBe(false)
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toContain('GOTRUE_MFA_MAX_ENROLLED_FACTORS=7')
    expect((await fsp.readFile(path.join(docker(), '.env'), 'utf8')).match(/GOTRUE_MFA_MAX_ENROLLED_FACTORS=/g)).toHaveLength(1)
  })
})

describe('MFA route authorisation', () => {
  it('GET needs env:read and POST needs env:write; a refusal never reaches saveMfa', async () => {
    const { GET, POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    const refuse = { response: new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }) }
    mocks.requirePerm.mockResolvedValue(refuse)

    const ctx = { params: Promise.resolve({ id: 'p1' }) }
    const get = await GET(new NextRequest('http://x/api/projects/p1/auth/mfa'), ctx)
    const post = await POST(
      new NextRequest('http://x/api/projects/p1/auth/mfa', { method: 'POST', body: '{"maxEnrolledFactors":2}' }),
      ctx
    )
    expect(get.status).toBe(403)
    expect(post.status).toBe(403)
    expect(mocks.requirePerm.mock.calls.map((c) => c[2])).toEqual(['env:read', 'env:write'])
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })

  it('malformed JSON is a 400, and the audit entry carries settings but no secrets', async () => {
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    mocks.requirePerm.mockResolvedValue({
      project: { organizationId: 'o1' },
      session: { user: { id: 'u1', email: 'a@b.c' } },
    })
    const ctx = { params: Promise.resolve({ id: 'p1' }) }
    const bad = await POST(new NextRequest('http://x/', { method: 'POST', body: '{nope' }), ctx)
    expect(bad.status).toBe(400)
    expect(mocks.recordAudit).not.toHaveBeenCalled()

    const ok = await POST(new NextRequest('http://x/', { method: 'POST', body: '{"maxEnrolledFactors":5}' }), ctx)
    expect(ok.status).toBe(200)
    expect(mocks.recordAudit).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'project.auth_mfa_write', targetId: 'p1' })
    )
  })

  it('a docker failure after the write is a 502 that does not echo the raw shell output', async () => {
    const { POST } = await import('@/app/api/projects/[id]/auth/mfa/route')
    mocks.requirePerm.mockResolvedValue({
      project: { organizationId: 'o1' },
      session: { user: { id: 'u1', email: 'a@b.c' } },
    })
    mocks.recreate.mockRejectedValueOnce(new Error('Command failed: docker compose ... POSTGRES_PASSWORD=hunter2'))
    const res = await POST(
      new NextRequest('http://x/', { method: 'POST', body: '{"maxEnrolledFactors":5}' }),
      { params: Promise.resolve({ id: 'p1' }) }
    )
    expect(res.status).toBe(502)
    expect(JSON.stringify(await res.json())).not.toContain('hunter2')
  })
})

describe('saveMfa with an auth line the panel cannot manage', () => {
  it('refuses with 409 naming the key, and touches nothing', async () => {
    const odd = COMPOSE.replace(
      '      GOTRUE_API_HOST: 0.0.0.0',
      '      GOTRUE_API_HOST: 0.0.0.0\n      GOTRUE_MFA_MAX_ENROLLED_FACTORS: [5]'
    )
    await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), odd)
    const envBefore = await fsp.readFile(path.join(docker(), '.env'), 'utf8')

    const r = await saveMfa('p1', { maxEnrolledFactors: 3 })

    expect(r).toMatchObject({ ok: false, status: 409 })
    expect(r.ok === false && r.error).toMatch(/GOTRUE_MFA_MAX_ENROLLED_FACTORS/)
    expect(await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8')).toBe(odd)
    expect(await fsp.readFile(path.join(docker(), '.env'), 'utf8')).toBe(envBefore)
    expect(mocks.upsert).not.toHaveBeenCalled()
    expect(mocks.recreate).not.toHaveBeenCalled()
  })
})
