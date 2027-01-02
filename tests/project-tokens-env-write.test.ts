import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * What a variable write does to the variables it does not name, and which bodies it refuses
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

describe('POST /env with a project token merges', () => {
  it('a one-key write keeps every other variable in the database and the file', async () => {
    const res = await post(writeEnv, { CI_FLAG: '1' }, 'token')
    expect(res.status).toBe(200)
    const all = ['ANON_KEY', 'CI_FLAG', 'JWT_SECRET', 'POSTGRES_PASSWORD', 'SERVICE_ROLE_KEY']
    expect([...w.env.keys()].sort()).toEqual(all)
    expect(fileKeys('.env')).toEqual(all)
    expect(w.env.get('JWT_SECRET')).toBe('j-core')
    expect(fileText('.env')).toContain('JWT_SECRET=j-core\n')
  })

  it('updates a key it names and leaves the rest', async () => {
    await post(writeEnv, { ANON_KEY: 'new-anon' }, 'token')
    expect(w.env.get('ANON_KEY')).toBe('new-anon')
    expect(w.env.get('SERVICE_ROLE_KEY')).toBe('s-core')
    expect(fileText('.env')).toContain('ANON_KEY=new-anon\n')
    expect(fileText('.env')).toContain('SERVICE_ROLE_KEY=s-core\n')
  })

  it('an empty body changes nothing', async () => {
    const before = fileText('.env')
    const res = await post(writeEnv, {}, 'token')
    expect(res.status).toBe(200)
    expect(w.env.size).toBe(4)
    expect(fileText('.env')).toBe(before)
  })

  it('records that the write merged, beside the token id', async () => {
    await post(writeEnv, { CI_FLAG: '1' }, 'token')
    expect(w.audits[0]).toMatchObject({ action: 'project.env_write', metadata: { keys: ['CI_FLAG'], viaToken: 't1' } })
  })
})

describe('POST /env with a panel session is still the editor save', () => {
  it('a key left out of the body is removed (the editor sends the full set)', async () => {
    const res = await post(writeEnv, { JWT_SECRET: 'j-core', ANON_KEY: 'a-core', SERVICE_ROLE_KEY: 's-core' }, 'session')
    expect(res.status).toBe(200)
    expect([...w.env.keys()]).not.toContain('POSTGRES_PASSWORD')
    expect(fileKeys('.env')).not.toContain('POSTGRES_PASSWORD')
  })
})

describe('POST /functions/env with a project token merges', () => {
  it('a one-key write keeps every other secret in the database and the file', async () => {
    const res = await post(writeFnEnv, { CI_SECRET: 'x' }, 'token')
    expect(res.status).toBe(200)
    const all = ['CI_SECRET', 'MAIL_KEY', 'STRIPE_KEY']
    expect([...w.secrets.keys()].sort()).toEqual(all)
    expect(fileKeys('.env.functions')).toEqual(all)
    expect(fileText('.env.functions')).toContain('STRIPE_KEY=sk\n')
  })

  it('updates a secret it names and leaves the rest', async () => {
    await post(writeFnEnv, { STRIPE_KEY: 'sk2' }, 'token')
    expect(w.secrets.get('STRIPE_KEY')).toBe('sk2')
    expect(w.secrets.get('MAIL_KEY')).toBe('mk')
    expect(fileText('.env.functions')).toContain('STRIPE_KEY=sk2\n')
    expect(fileText('.env.functions')).toContain('MAIL_KEY=mk\n')
  })

  it('an empty body changes nothing', async () => {
    const res = await post(writeFnEnv, {}, 'token')
    expect(res.status).toBe(200)
    expect(w.secrets.size).toBe(2)
    expect(fileKeys('.env.functions')).toEqual(['MAIL_KEY', 'STRIPE_KEY'])
  })
})

describe('POST /functions/env with a panel session is still the full set', () => {
  it('a secret left out of the body is removed', async () => {
    const res = await post(writeFnEnv, { STRIPE_KEY: 'sk' }, 'session')
    expect(res.status).toBe(200)
    expect([...w.secrets.keys()]).toEqual(['STRIPE_KEY'])
    expect(fileKeys('.env.functions')).toEqual(['STRIPE_KEY'])
  })
})

describe('both routes refuse a body that cannot be written as KEY=value lines, before any write', () => {
  const VALUE = 'topsecret-value-123'
  const bad: Array<[string, unknown, string]> = [
    ['a line feed in a value', { GOOD: `a\nSECOND=${VALUE}` }, 'GOOD'],
    ['a carriage return in a value', { GOOD: `a\rSECOND=${VALUE}` }, 'GOOD'],
    ['a CRLF in a value', { GOOD: `a\r\nSECOND=${VALUE}` }, 'GOOD'],
    ['a NUL in a value', { GOOD: `a\0${VALUE}` }, 'GOOD'],
    ['a Unicode line separator is not a line break for compose, and stays allowed', null, ''],
    ['a key with a space', { 'A B': VALUE }, 'A B'],
    ['a key with an equals sign', { 'A=B': VALUE }, 'A=B'],
    ['a key that starts with a digit', { '1A': VALUE }, '1A'],
    ['an empty key', { '': VALUE }, ''],
    ['a key with a line break', { 'A\nB': VALUE }, 'A'],
    ['a key with a dash', { 'A-B': VALUE }, 'A-B'],
    ['a key with a dot', { 'A.B': VALUE }, 'A.B'],
    ['a key with a non-ASCII letter', { 'ÆØÅ': VALUE }, 'ÆØÅ'],
    ['a number value', { GOOD: 5 }, 'GOOD'],
    ['a boolean value', { GOOD: true }, 'GOOD'],
    ['a null value', { GOOD: null }, 'GOOD'],
    ['an object value', { GOOD: { nested: VALUE } }, 'GOOD'],
    ['an array value', { GOOD: [VALUE] }, 'GOOD'],
  ]

  for (const [label, body, key] of bad) {
    if (body === null) continue
    for (const [name, route, table, file] of [
      ['/env', writeEnv, 'env', '.env'],
      ['/functions/env', writeFnEnv, 'secrets', '.env.functions'],
    ] as const) {
      for (const as of ['token', 'session'] as const) {
        it(`${name} (${as}): ${label} -> 400, names the key, never the value, writes nothing`, async () => {
          const map = table === 'env' ? w.env : w.secrets
          const dbBefore = JSON.stringify([...map])
          const fileBefore = fileText(file)
          const res = await post(route, body, as)
          const text = await res.text()
          expect(res.status).toBe(400)
          expect(text).not.toContain(VALUE)
          expect(text).not.toContain('SECOND')
          if (key && !key.includes('\n')) expect(text).toContain(key)
          expect(JSON.stringify([...map])).toBe(dbBefore)
          expect(fileText(file)).toBe(fileBefore)
          expect(w.audits).toEqual([])
        })
      }
    }
  }

  for (const [name, route] of [['/env', writeEnv], ['/functions/env', writeFnEnv]] as const) {
    for (const [label, raw] of [
      ['an array body', '["A","B"]'],
      ['a string body', '"x"'],
      ['a number body', '5'],
      ['a null body', 'null'],
    ] as const) {
      it(`${name}: ${label} -> 400`, async () => {
        const res = await post(route, raw, 'token', true)
        expect(res.status).toBe(400)
      })
    }
  }

  it('a bad key beside good ones writes none of them', async () => {
    const res = await post(writeEnv, { OK_ONE: '1', 'BAD KEY': '2', OK_TWO: '3' }, 'token')
    expect(res.status).toBe(400)
    expect([...w.env.keys()].sort()).toEqual(Object.keys(CORE).sort())
    expect(fileKeys('.env')).toEqual(Object.keys(CORE).sort())
  })

  it('an own "__proto__" key from JSON is an ordinary key and pollutes nothing', async () => {
    const res = await post(writeEnv, '{"__proto__":"x","CI_FLAG":"1"}', 'token', true)
    expect(({} as Record<string, unknown>).CI_FLAG).toBeUndefined()
    expect(res.status).toBe(400)
    expect(Object.keys(CORE).every((k) => w.env.has(k))).toBe(true)
  })

  it('non-ASCII and empty VALUES are fine', async () => {
    const res = await post(writeEnv, { GREETING: 'blåbærgrød æøå', EMPTY: '' }, 'token')
    expect(res.status).toBe(200)
    expect(w.env.get('GREETING')).toBe('blåbærgrød æøå')
    expect(w.env.get('EMPTY')).toBe('')
  })
})
