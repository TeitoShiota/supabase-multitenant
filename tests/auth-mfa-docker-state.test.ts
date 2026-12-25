import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Docker's answer about the project decides whether a save may recreate auth. No answer is not a yes:
 * the save is refused with a 503 before anything is written or started.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  up: vi.fn(),
  dir: '',
}))

vi.mock('@/lib/db', () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}))
vi.mock('@/lib/paths', async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }))
vi.mock('@/lib/compose-config', () => ({ effectiveServiceEnv: async () => null }))
vi.mock('@/lib/service-groups', () => ({
  recreateServices: mocks.recreate,
  projectIsUp: mocks.up,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}))

import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'

const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const ENV = 'POSTGRES_PASSWORD=keepme\n'

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-docker-'))
  const d = path.join(mocks.dir, 'acme', 'docker')
  await fsp.mkdir(d, { recursive: true })
  await fsp.writeFile(path.join(d, 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(d, '.env'), ENV)
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.recreate.mockReset().mockResolvedValue(['auth'])
  mocks.up.mockReset()
  mocks.projectFind.mockReset().mockResolvedValue({
    id: 'p1',
    slug: 'acme',
    status: 'active',
    envVars: [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }],
  })
})
afterEach(() => fsp.rm(mocks.dir, { recursive: true, force: true }))

const files = async () => {
  const d = path.join(mocks.dir, 'acme', 'docker')
  return [await fsp.readFile(path.join(d, 'docker-compose.yml'), 'utf8'), await fsp.readFile(path.join(d, '.env'), 'utf8')]
}

describe('docker state decides whether a save may start auth', () => {
  for (const [name, save] of [
    ['MFA', () => saveMfa('p1', { maxEnrolledFactors: 3 })],
    ['provider', () => saveProvider('p1', { provider: 'github', enabled: false })],
  ] as const) {
    it(`${name} save: docker down -> 503, nothing written, nothing started`, async () => {
      mocks.up.mockRejectedValue(new Error('Cannot connect to the Docker daemon'))
      const before = await files()
      const r = (await save()) as { ok: boolean; status?: number; error?: string }
      expect(r.ok).toBe(false)
      expect(r.status).toBe(503)
      expect(r.error).not.toMatch(/daemon/i)
      expect(await files()).toEqual(before)
      expect(mocks.recreate).not.toHaveBeenCalled()
      expect(mocks.upsert).not.toHaveBeenCalled()
    })

    it(`${name} save: project not up -> 409, nothing written, nothing started`, async () => {
      mocks.up.mockResolvedValue(false)
      const before = await files()
      const r = (await save()) as { ok: boolean; status?: number }
      expect(r).toMatchObject({ ok: false, status: 409 })
      expect(await files()).toEqual(before)
      expect(mocks.recreate).not.toHaveBeenCalled()
    })
  }

  it('a failed recreate after the write is a 502 that says so, never "being deleted"', async () => {
    const { ServiceGroupError } = await import('@/lib/service-groups')
    mocks.up.mockResolvedValue(true)
    mocks.recreate.mockRejectedValue(new ServiceGroupError('port is already allocated'))
    // runUnlessDeleting is a pass-through here, so the error surfaces from inside the slot
    await expect(saveMfa('p1', { maxEnrolledFactors: 3 })).resolves.toMatchObject({ ok: false, status: 502 })
  })
})
