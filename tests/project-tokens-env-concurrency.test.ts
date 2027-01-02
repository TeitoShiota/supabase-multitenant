import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Variable writes that run at the same time, and keys named like built-in object properties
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

const fileKeys = (name: string) =>
  fs.readFileSync(path.join(docker, name), 'utf8').split('\n').filter(Boolean).map((l) => l.slice(0, l.indexOf('='))).sort()
const fileText = (name: string) => fs.readFileSync(path.join(docker, name), 'utf8')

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

const PROTO_NAMES = Object.getOwnPropertyNames(Object.prototype).filter((n) => n !== '__proto__')

describe('keys named like Object.prototype members', () => {
  it.each(PROTO_NAMES)('%s: stored by a token, kept verbatim in file and database by the next write', async (key) => {
    expect((await post(writeEnv, { [key]: 'stored' }, 'token')).status).toBe(200)
    expect((await post(writeEnv, { CI_FLAG: '1' }, 'token')).status).toBe(200)
    expect(w.env.get(key)).toBe('stored')
    expect(fileText('.env')).toContain(`\n${key}=stored\n`)
    expect(fileText('.env')).not.toContain('[native code]')
  })

  it.each(PROTO_NAMES)('%s: a session full-set save keeps a file-only line verbatim too', async (key) => {
    fs.appendFileSync(path.join(docker, '.env'), `${key}=file-only\n`)
    expect((await post(writeEnv, { ...CORE, EXTRA: 'x' }, 'session')).status).toBe(200)
    expect(fileText('.env')).toContain(`\n${key}=file-only\n`)
    expect(fileText('.env')).not.toContain('[native code]')
  })

  it.each(PROTO_NAMES)('%s: a function secret named so survives the next merge', async (key) => {
    expect((await post(writeFnEnv, { [key]: 'stored' }, 'token')).status).toBe(200)
    expect((await post(writeFnEnv, { FN_A: '1' }, 'token')).status).toBe(200)
    expect(w.secrets.get(key)).toBe('stored')
    expect(fileText('.env.functions')).toContain(`${key}=stored\n`)
    expect(fileText('.env.functions')).not.toContain('[native code]')
  })

  it('mergeEnvFile: an inherited name is not a match for an unrelated line', async () => {
    const { mergeEnvFile } = await import('../src/lib/env-file')
    fs.appendFileSync(path.join(docker, '.env'), 'toString=keep\nconstructor=keep\n')
    await mergeEnvFile(path.join(docker, '.env'), { CI_FLAG: '1' })
    expect(fileText('.env')).toContain('toString=keep\nconstructor=keep\n')
  })
})

describe('writes at the same time', () => {
  it('env: three token merges leave all three keys in the file and the database', async () => {
    const results = await Promise.all(['CI_A', 'CI_B', 'CI_C'].map((k, i) => post(writeEnv, { [k]: String(i) }, 'token')))
    expect(results.map((r) => r.status)).toEqual([200, 200, 200])
    expect(fileKeys('.env')).toEqual(expect.arrayContaining(['CI_A', 'CI_B', 'CI_C', ...Object.keys(CORE)]))
    for (const k of ['CI_A', 'CI_B', 'CI_C']) expect(w.env.has(k)).toBe(true)
  })

  it('env: twenty token merges, file and database hold the same key set', async () => {
    const keys = Array.from({ length: 20 }, (_, i) => `CI_${i}`)
    await Promise.all(keys.map((k) => post(writeEnv, { [k]: 'v' }, 'token')))
    expect(fileKeys('.env')).toEqual([...w.env.keys()].sort())
  })

  it('env: token merges and a session full-set save at once end with file = database', async () => {
    await Promise.all([
      post(writeEnv, { CI_A: '1' }, 'token'),
      post(writeEnv, { ...CORE, FROM_SESSION: 'x' }, 'session'),
      post(writeEnv, { CI_B: '2' }, 'token'),
    ])
    expect(fileKeys('.env')).toEqual([...w.env.keys()].sort())
  })

  it('env: the same key written twice at once ends with the same value in file and database', async () => {
    const db = (await import('@/lib/db')).prisma as unknown as {
      projectEnvVar: { upsert: (a: { where: { projectId_key: { key: string } }; update: { value: string } }) => Promise<unknown> }
    }
    const real = db.projectEnvVar.upsert
    let first = true
    let release!: () => void
    const gate = new Promise<void>((r) => {
      release = r
    })
    // The first call stores its value, then stalls before it reaches the file.
    db.projectEnvVar.upsert = async (args) => {
      const out = await real(args)
      if (first) {
        first = false
        await gate
      }
      return out
    }
    const a = post(writeEnv, { CI_SAME: 'one' }, 'token')
    await new Promise((r) => setTimeout(r, 20))
    const b = post(writeEnv, { CI_SAME: 'two' }, 'token')
    await new Promise((r) => setTimeout(r, 20))
    release()
    const [ra, rb] = await Promise.all([a, b])
    db.projectEnvVar.upsert = real
    expect([ra.status, rb.status]).toEqual([200, 200])
    expect(fileText('.env')).toContain(`CI_SAME=${w.env.get('CI_SAME')}\n`)
  })

  it('env: a failed write does not block the next one', async () => {
    const db = (await import('@/lib/db')).prisma as unknown as { projectEnvVar: { upsert: (a: unknown) => Promise<unknown> } }
    const real = db.projectEnvVar.upsert
    db.projectEnvVar.upsert = async () => {
      throw new Error('db down')
    }
    const bad = await post(writeEnv, { CI_A: '1' }, 'token')
    db.projectEnvVar.upsert = real
    expect(bad.status).toBe(500)
    expect((await post(writeEnv, { CI_B: '2' }, 'token')).status).toBe(200)
    expect(fileKeys('.env')).toContain('CI_B')
  })

  it('functions env: two token merges at once hold all keys in the file', async () => {
    const results = await Promise.all([post(writeFnEnv, { FN_A: '1' }, 'token'), post(writeFnEnv, { FN_B: '2' }, 'token')])
    expect(results.map((r) => r.status)).toEqual([200, 200])
    expect(fileKeys('.env.functions')).toEqual(['FN_A', 'FN_B', 'MAIL_KEY', 'STRIPE_KEY'])
  })

  it('functions env: a merge whose read ran before another merge finished still ends with both keys', async () => {
    const db = (await import('@/lib/db')).prisma as unknown as {
      projectFunctionSecret: { findMany: () => Promise<unknown> }
    }
    const real = db.projectFunctionSecret.findMany
    let first = true
    let release!: () => void
    const gate = new Promise<void>((r) => {
      release = r
    })
    db.projectFunctionSecret.findMany = async () => {
      const rows = await real()
      if (first) {
        first = false
        await gate
      }
      return rows
    }
    const a = post(writeFnEnv, { FN_A: '1' }, 'token')
    await new Promise((r) => setTimeout(r, 20))
    const b = post(writeFnEnv, { FN_B: '2' }, 'token')
    await new Promise((r) => setTimeout(r, 20))
    release()
    const [ra, rb] = await Promise.all([a, b])
    db.projectFunctionSecret.findMany = real
    expect([ra.status, rb.status]).toEqual([200, 200])
    expect([...w.secrets.keys()].sort()).toEqual(['FN_A', 'FN_B', 'MAIL_KEY', 'STRIPE_KEY'])
    expect(fileKeys('.env.functions')).toEqual(['FN_A', 'FN_B', 'MAIL_KEY', 'STRIPE_KEY'])
  })

  it('functions env: token merges and a session full-set save at once end with file = database', async () => {
    await Promise.all([
      post(writeFnEnv, { FN_A: '1' }, 'token'),
      post(writeFnEnv, { STRIPE_KEY: 'sk', FN_S: 's' }, 'session'),
      post(writeFnEnv, { FN_B: '2' }, 'token'),
    ])
    expect(fileKeys('.env.functions')).toEqual([...w.secrets.keys()].sort())
  })

  it('env and functions env at once on the same project do not lose each other', async () => {
    await Promise.all([post(writeEnv, { CI_A: '1' }, 'token'), post(writeFnEnv, { FN_A: '1' }, 'token'), post(writeEnv, { CI_B: '2' }, 'token')])
    expect(fileKeys('.env')).toEqual([...w.env.keys()].sort())
    expect(fileKeys('.env.functions')).toEqual([...w.secrets.keys()].sort())
  })

  it('direct mergeEnvFile callers are serialised on the same file as the routes', async () => {
    const { mergeEnvFile } = await import('../src/lib/env-file')
    await Promise.all(Array.from({ length: 15 }, (_, i) => mergeEnvFile(path.join(docker, '.env'), { [`DIRECT_${i}`]: 'v' })))
    expect(fileKeys('.env').filter((k) => k.startsWith('DIRECT_'))).toHaveLength(15)
  })
})
