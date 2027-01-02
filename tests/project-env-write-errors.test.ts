import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * The 500 of a failed variable write on both routes: it says what failed, never where
 * (ADR-0006). The routes, requireProjectAccess, updateProjectEnvVars, updateFunctionSecrets and
 * mergeEnvFile are real and write to a scratch DATA_PATH; only the database is in memory.
 */
const w = vi.hoisted(() => ({
  session: null as null | { user: { id: string; email: string } },
  env: new Map<string, string>(),
  secrets: new Map<string, string>(),
  tokens: [] as Array<Record<string, unknown>>,
  audits: [] as Array<Record<string, unknown>>,
}))

vi.mock('@/lib/api-auth', () => ({
  getSession: async () => w.session,
  unauthorized: () => Response.json({ error: 'Unauthorized' }, { status: 401 }),
  notFound: (what = 'Project') => Response.json({ error: `${what} not found` }, { status: 404 }),
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    apiToken: {
      findUnique: async ({ where }: { where: { tokenHash: string } }) => w.tokens.find((t) => t.tokenHash === where.tokenHash) ?? null,
      update: async () => ({}),
    },
    user: {
      findUnique: async ({ where }: { where: { id: string } }) =>
        where.id === 'dev' ? { id: 'dev', email: 'd@x.test', role: 'member', disabled: false } : null,
    },
    project: {
      findUnique: async ({ where }: { where: { id: string } }) =>
        where.id === 'p1' ? { id: 'p1', slug: 'one', name: 'One', status: 'active', organizationId: 'o1', ownerId: 'owner' } : null,
    },
    organization: { findUnique: async () => ({ id: 'o1', ownerId: 'owner' }) },
    organizationMember: { findUnique: async () => ({ organizationId: 'o1', userId: 'dev', role: 'developer', customRole: null }) },
    projectEnvVar: {
      findMany: async () => [...w.env].map(([key, value]) => ({ key, value })),
      deleteMany: async ({ where }: { where: { key: { in: string[] } } }) => {
        for (const k of where.key.in) w.env.delete(k)
        return { count: where.key.in.length }
      },
      upsert: async ({ where, update }: { where: { projectId_key: { key: string } }; update: { value: string } }) => {
        w.env.set(where.projectId_key.key, update.value)
        return {}
      },
    },
    projectFunctionSecret: {
      findMany: async () => [...w.secrets].map(([key, value]) => ({ key, value })),
      deleteMany: async ({ where }: { where: { key?: { notIn: string[] } } }) => {
        for (const k of [...w.secrets.keys()]) if (!where.key || !where.key.notIn.includes(k)) w.secrets.delete(k)
        return { count: 0 }
      },
      upsert: async ({ where, update }: { where: { projectId_key: { key: string } }; update: { value: string } }) => {
        w.secrets.set(where.projectId_key.key, update.value)
        return {}
      },
    },
  },
}))
vi.mock('@/lib/access', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/access')>()),
  recordAudit: async (entry: Record<string, unknown>) => { w.audits.push(entry) },
}))

import { mintApiToken } from '../src/lib/api-tokens'
import { POST as writeEnv } from '../src/app/api/projects/[id]/env/route'
import { POST as writeFnEnv } from '../src/app/api/projects/[id]/functions/env/route'

const tok = mintApiToken()
const CORE = { JWT_SECRET: 'j-core', POSTGRES_PASSWORD: 'p-core', ANON_KEY: 'a-core', SERVICE_ROLE_KEY: 's-core' }
let data: string
let docker: string

const post = (route: typeof writeEnv, body: unknown, as: 'token' | 'session', raw = false) =>
  route(
    new Request('http://panel.test/api/projects/p1/env', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(as === 'token' ? { authorization: `Bearer ${tok.token}` } : {}) },
      body: raw ? (body as string) : JSON.stringify(body),
    }) as never,
    { params: Promise.resolve({ id: 'p1' }) }
  )


beforeEach(() => {
  const base = path.join(os.homedir(), '.cache', 'smt-tmp')
  fs.mkdirSync(base, { recursive: true })
  data = fs.mkdtempSync(path.join(base, 'b6-env-write-'))
  process.env.SUPABASE_MULTITENANT_MODE = 'production'
  process.env.DATA_PATH = data
  docker = path.join(data, 'projects', 'one', 'docker')
  fs.mkdirSync(docker, { recursive: true })
  fs.writeFileSync(path.join(docker, '.env'), Object.entries(CORE).map(([k, v]) => `${k}=${v}`).join('\n') + '\n', { mode: 0o600 })
  fs.writeFileSync(path.join(docker, '.env.functions'), 'STRIPE_KEY=sk\nMAIL_KEY=mk\n', { mode: 0o600 })
  fs.writeFileSync(path.join(docker, 'docker-compose.yml'), 'services:\n  functions:\n    image: x\n')
  w.session = { user: { id: 'dev', email: 'd@x.test' } }
  w.env = new Map(Object.entries(CORE))
  w.secrets = new Map([['STRIPE_KEY', 'sk'], ['MAIL_KEY', 'mk']])
  w.audits = []
  w.tokens = [{ id: 't1', tokenHash: tok.tokenHash, prefix: tok.prefix, scope: 'write', projectId: 'p1', createdById: 'dev', revokedAt: null, expiresAt: null }]
})
afterEach(() => fs.rmSync(data, { recursive: true, force: true }))

describe('a failed write answers with a fixed text, and the detail stays in the server log', () => {
  const canWriteIntoReadOnlyDir = () => {
    fs.chmodSync(docker, 0o500)
    try {
      fs.writeFileSync(path.join(docker, 'probe'), 'x')
      fs.rmSync(path.join(docker, 'probe'))
      return true
    } catch {
      return false
    } finally {
      fs.chmodSync(docker, 0o700)
    }
  }

  for (const as of ['token', 'session'] as const) {
    it(`POST /env (${as}): the 500 names neither the data path nor the project directory`, async () => {
      expect(canWriteIntoReadOnlyDir(), 'run as a user the file mode applies to (not root)').toBe(false)
      const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      fs.chmodSync(docker, 0o500)
      try {
        const r = await post(writeEnv, { CI_FLAG: '1' }, as)
        expect(r.status).toBe(500)
        const text = await r.text()
        expect(text).not.toContain(data)
        expect(text).not.toContain('/projects/')
        expect(text).not.toMatch(/EACCES|ENOSPC|tmp/)
        expect(JSON.parse(text)).toEqual({ error: 'Could not write the project variables' })
      } finally {
        fs.chmodSync(docker, 0o700)
      }
      // The detail is kept for the operator.
      expect(log.mock.calls.flat().map(String).join(' ')).toMatch(/EACCES/)
      log.mockRestore()
    })

    it(`POST /functions/env (${as}): the 500 names neither the data path nor the project directory`, async () => {
      expect(canWriteIntoReadOnlyDir(), 'run as a user the file mode applies to (not root)').toBe(false)
      const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      fs.chmodSync(docker, 0o500)
      try {
        const r = await post(writeFnEnv, { FN_A: '1' }, as)
        expect(r.status).toBe(500)
        const text = await r.text()
        expect(text).not.toContain(data)
        expect(text).not.toContain('/projects/')
        expect(text).not.toMatch(/EACCES|ENOSPC|tmp/)
        expect(JSON.parse(text)).toEqual({ error: 'Could not write the function secrets' })
      } finally {
        fs.chmodSync(docker, 0o700)
      }
      expect(log.mock.calls.flat().map(String).join(' ')).toMatch(/EACCES/)
      log.mockRestore()
    })
  }

  it('a database failure is also a fixed text: no host or query in the body', async () => {
    const { prisma } = await import('@/lib/db')
    const target = prisma.projectEnvVar as unknown as { upsert: unknown }
    const orig = target.upsert
    target.upsert = async () => {
      throw new Error('connect ECONNREFUSED db.internal.example:5432')
    }
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const r = await post(writeEnv, { CI_FLAG: '1' }, 'token')
      expect(r.status).toBe(500)
      const text = await r.text()
      expect(text).not.toContain('ECONNREFUSED')
      expect(text).not.toContain('db.internal')
      expect(JSON.parse(text)).toEqual({ error: 'Could not write the project variables' })
    } finally {
      target.upsert = orig
      log.mockRestore()
    }
  })
})
