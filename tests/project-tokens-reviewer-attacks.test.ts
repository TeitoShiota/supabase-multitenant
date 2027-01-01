import { beforeEach, describe, expect, it, vi } from 'vitest'

/** Attacks on token kinds and header shapes: a platform read/write token, header spellings, and the platform revoke route. */
const w = vi.hoisted(() => ({ tokens: [] as Array<Record<string, unknown>>, effects: [] as string[] }))

vi.mock('@/lib/api-auth', () => ({
  getSession: async () => null,
  unauthorized: () => Response.json({ error: 'Unauthorized' }, { status: 401 }),
  notFound: (what = 'Project') => Response.json({ error: `${what} not found` }, { status: 404 }),
}))
vi.mock('@/lib/db', () => ({
  prisma: {
    apiToken: {
      findUnique: async ({ where }: { where: { tokenHash?: string; id?: string } }) =>
        w.tokens.find((t) => (where.tokenHash ? t.tokenHash === where.tokenHash : t.id === where.id)) ?? null,
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const t = w.tokens.find((x) => x.id === where.id)
        if (t && 'revokedAt' in data) w.effects.push(`revoked ${where.id}`)
        if (t) Object.assign(t, data)
        return t
      },
    },
    auditLog: { create: async () => ({}) },
    user: { findUnique: async ({ where }: { where: { id: string } }) => ({ id: where.id, email: `${where.id}@x.test`, role: where.id === 'sys' ? 'admin' : 'member', disabled: false }) },
    project: {
      findUnique: async ({ where }: { where: { id: string } }) =>
        where.id === 'p1' ? { id: 'p1', slug: 'one', name: 'One', status: 'active', organizationId: 'o1', ownerId: 'owner' } : null,
    },
    organization: { findUnique: async () => ({ id: 'o1', ownerId: 'owner' }) },
    organizationMember: {
      findUnique: async ({ where }: { where: { organizationId_userId: { userId: string } } }) =>
        ['dev', 'sys'].includes(where.organizationId_userId.userId)
          ? { organizationId: 'o1', userId: where.organizationId_userId.userId, role: 'developer', customRole: null }
          : null,
    },
  },
}))
vi.mock('@/lib/edge-functions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/edge-functions')>()),
  listFunctions: async () => { w.effects.push('list functions'); return [] },
  sharedInfo: async () => ({ files: 0 }),
  deployFunction: async (_s: string, name: string) => { w.effects.push('deploy function'); return { name, sizeBytes: 1 } },
  restartFunctionsRuntime: async () => true,
}))
vi.mock('@/lib/access', async (importOriginal) => ({ ...(await importOriginal<typeof import('../src/lib/access')>()), recordAudit: async () => undefined }))

import { mintApiToken } from '../src/lib/api-tokens'
import { GET as listFns, POST as deployFn } from '../src/app/api/projects/[id]/functions/route'
import { DELETE as platformRevoke } from '../src/app/api/tokens/[id]/route'

const t = { pw: mintApiToken(), pr: mintApiToken(), padmin: mintApiToken(), proj: mintApiToken() }
const row = (k: { tokenHash: string; prefix: string }, id: string, over: Record<string, unknown>) => ({
  id, name: 'x', tokenHash: k.tokenHash, prefix: k.prefix, scope: 'write', projectId: 'p1', createdById: 'dev', revokedAt: null, expiresAt: null, ...over,
})
beforeEach(() => {
  w.effects = []
  w.tokens = [
    row(t.pw, 'plat-write', { projectId: null, createdById: 'sys' }),
    row(t.pr, 'plat-read', { projectId: null, scope: 'read', createdById: 'sys' }),
    row(t.padmin, 'plat-admin', { projectId: null, scope: 'admin', createdById: 'sys' }),
    row(t.proj, 'proj-write', { createdById: 'sys' }),
  ]
})
const req = (method: string, auth: string, body?: unknown) =>
  new Request('http://panel.test/x', { method, headers: { 'content-type': 'application/json', authorization: auth }, body: body === undefined ? undefined : JSON.stringify(body) })
const ctx = (id = 'p1') => ({ params: Promise.resolve({ id }) })

describe('reviewer attacks', () => {
  it('platform WRITE token (creator is a developer in the org) gets nothing on project routes', async () => {
    const a = await deployFn(req('POST', `Bearer ${t.pw.token}`, { name: 'x', source: 'y' }) as never, ctx())
    const b = await listFns(req('GET', `Bearer ${t.pr.token}`) as never, ctx())
    expect([a.status, b.status]).toEqual([403, 403])
    expect(w.effects).toEqual([])
  })
  it('lower-case scheme, extra spaces and tabs still identify the token (no silent session fallback)', async () => {
    for (const h of [`bearer ${t.proj.token}`, `Bearer    ${t.proj.token}`, `\tBearer ${t.proj.token} `]) {
      const res = await listFns(req('GET', h) as never, ctx())
      expect(res.status).toBe(200)
    }
  })
  it('two tokens in one header, or a token with a trailing junk segment, are not accepted', async () => {
    for (const h of [`Bearer ${t.proj.token} ${t.proj.token}`, `Bearer ${t.proj.token},x`, `Bearer ${t.proj.token}\u0000`]) {
      let status: number
      try { status = (await deployFn(req('POST', h, { name: 'x', source: 'y' }) as never, ctx())).status } catch { status = -1 }
      expect(status).not.toBe(201)
    }
    expect(w.effects).not.toContain('deploy function')
  })
  it('platform DELETE /api/tokens/<id> refuses a project token id, even from its own creator (404)', async () => {
    const res = await platformRevoke(req('DELETE', `Bearer ${t.padmin.token}`), { params: Promise.resolve({ id: 'proj-write' }) })
    expect(res.status).toBe(404)
    expect(w.effects).toEqual([])
  })
})
