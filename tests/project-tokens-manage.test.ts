import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * POST|GET /api/projects/[id]/tokens and DELETE /api/projects/[id]/tokens/[tokenId].
 * project-tokens.ts, access.ts, authz.ts, api-tokens.ts and the route code are real; the database is an
 * in-memory world.
 */
interface TokenRow {
  id: string; name: string; tokenHash: string; prefix: string; scope: string; projectId: string | null
  createdById: string | null; createdAt: Date; lastUsedAt: Date | null; expiresAt: Date | null; revokedAt: Date | null
}
const w = vi.hoisted(() => ({
  session: null as null | { user: { id: string; email: string } },
  users: new Map<string, { id: string; email: string; role: string; disabled: boolean }>(),
  members: [] as Array<{ organizationId: string; userId: string; role: string; customRole: null }>,
  projects: new Map<string, { id: string; slug: string; name: string; status: string; organizationId: string | null; ownerId: string }>(),
  tokens: [] as TokenRow[],
  audits: [] as Array<Record<string, unknown>>,
  seq: 0,
  createFailsWith: null as null | { code: string },
}))

const match = (t: TokenRow, where: Record<string, unknown>): boolean => {
  for (const [k, v] of Object.entries(where)) {
    if (k === 'OR') {
      if (!(v as Array<Record<string, unknown>>).some((c) => match(t, c))) return false
    } else if (v !== null && typeof v === 'object' && 'gt' in (v as object)) {
      const val = t[k as keyof TokenRow] as Date | null
      if (!val || !(val > (v as { gt: Date }).gt)) return false
    } else if ((t[k as keyof TokenRow] ?? null) !== v) return false
  }
  return true
}
const pick = (t: TokenRow, select?: Record<string, boolean>) =>
  select ? Object.fromEntries(Object.entries(select).filter(([, on]) => on).map(([k]) => [k, t[k as keyof TokenRow]])) : t

vi.mock('@/lib/api-auth', () => ({
  getSession: async () => w.session,
  unauthorized: () => Response.json({ error: 'Unauthorized' }, { status: 401 }),
  notFound: (what = 'Project') => Response.json({ error: `${what} not found` }, { status: 404 }),
}))
vi.mock('@/lib/db', () => {
  const apiToken = {
    findUnique: async ({ where }: { where: { tokenHash?: string; id?: string } }) =>
      w.tokens.find((t) => (where.tokenHash ? t.tokenHash === where.tokenHash : t.id === where.id)) ?? null,
    findMany: async ({ where, select }: { where: Record<string, unknown>; select?: Record<string, boolean> }) =>
      w.tokens.filter((t) => match(t, where)).sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime()).map((t) => pick(t, select)),
    findFirst: async ({ where, select }: { where: Record<string, unknown>; select?: Record<string, boolean> }) => {
      const t = w.tokens.find((x) => match(x, where))
      return t ? pick(t, select) : null
    },
    count: async ({ where }: { where: Record<string, unknown> }) => w.tokens.filter((t) => match(t, where)).length,
    create: async ({ data, select }: { data: Partial<TokenRow>; select?: Record<string, boolean> }) => {
      if (w.createFailsWith) throw Object.assign(new Error('serialization'), w.createFailsWith)
      const row: TokenRow = {
        id: `tok${++w.seq}`, name: '', tokenHash: '', prefix: '', scope: 'admin', projectId: null, createdById: null,
        createdAt: new Date(Date.now() + w.seq), lastUsedAt: null, expiresAt: null, revokedAt: null, ...data,
      }
      w.tokens.push(row)
      return pick(row, select)
    },
    update: async ({ where, data }: { where: { id: string }; data: Partial<TokenRow> }) => {
      const t = w.tokens.find((x) => x.id === where.id)!
      Object.assign(t, data)
      return t
    },
    updateMany: async ({ where, data }: { where: Record<string, unknown>; data: Partial<TokenRow> }) => {
      const hits = w.tokens.filter((t) => match(t, where))
      hits.forEach((t) => Object.assign(t, data))
      return { count: hits.length }
    },
  }
  const prisma = {
    apiToken,
    user: { findUnique: async ({ where }: { where: { id: string } }) => w.users.get(where.id) ?? null },
    project: { findUnique: async ({ where }: { where: { id: string } }) => w.projects.get(where.id) ?? null },
    organization: { findUnique: async ({ where }: { where: { id: string } }) => (where.id === 'o1' ? { id: 'o1', ownerId: 'owner' } : null) },
    organizationMember: {
      findUnique: async ({ where }: { where: { organizationId_userId: { organizationId: string; userId: string } } }) =>
        w.members.find((m) => m.organizationId === where.organizationId_userId.organizationId && m.userId === where.organizationId_userId.userId) ?? null,
    },
    auditLog: { create: async ({ data }: { data: Record<string, unknown> }) => { w.audits.push(data) } },
    $transaction: async (fn: (tx: unknown) => Promise<unknown>) => fn({ apiToken }),
  }
  return { prisma }
})

import { mintApiToken } from '../src/lib/api-tokens'
import { GET as listTokens, POST as mintToken } from '../src/app/api/projects/[id]/tokens/route'
import { DELETE as revokeToken } from '../src/app/api/projects/[id]/tokens/[tokenId]/route'
import { GET as listPlatformTokens } from '../src/app/api/tokens/route'
import { PROJECT_TOKEN_MAX_LIVE } from '../src/lib/project-tokens'

const platform = mintApiToken() // admin-scope platform token of system admin "sys" (also an admin of o1 in one test)
const platformMember = mintApiToken() // admin-scope platform token of "admin1", org admin of o1
const readOnlyPlatform = mintApiToken()
const projectTok = mintApiToken()

const base = (over: Partial<TokenRow>): TokenRow => ({
  id: 'x', name: 'n', tokenHash: '', prefix: '', scope: 'admin', projectId: null, createdById: 'sys',
  createdAt: new Date(0), lastUsedAt: null, expiresAt: null, revokedAt: null, ...over,
})

beforeEach(() => {
  w.session = null
  w.audits = []
  w.seq = 0
  w.createFailsWith = null
  w.users = new Map([
    // admin1 is both a system administrator (a platform token needs one) and an admin of o1.
    ['admin1', { id: 'admin1', email: 'a@x.test', role: 'admin', disabled: false }],
    ['dev', { id: 'dev', email: 'd@x.test', role: 'member', disabled: false }],
    ['viewer', { id: 'viewer', email: 'v@x.test', role: 'member', disabled: false }],
    ['sys', { id: 'sys', email: 's@x.test', role: 'admin', disabled: false }],
  ])
  w.members = [
    { organizationId: 'o1', userId: 'admin1', role: 'admin', customRole: null },
    { organizationId: 'o1', userId: 'dev', role: 'developer', customRole: null },
    { organizationId: 'o1', userId: 'viewer', role: 'viewer', customRole: null },
  ]
  w.projects = new Map([
    ['p1', { id: 'p1', slug: 'one', name: 'One', status: 'active', organizationId: 'o1', ownerId: 'owner' }],
    ['p2', { id: 'p2', slug: 'two', name: 'Two', status: 'active', organizationId: 'o2', ownerId: 'owner2' }],
  ])
  w.tokens = [
    base({ id: 'plat', tokenHash: platform.tokenHash, prefix: platform.prefix, createdById: 'sys' }),
    base({ id: 'platm', tokenHash: platformMember.tokenHash, prefix: platformMember.prefix, createdById: 'admin1' }),
    base({ id: 'platro', tokenHash: readOnlyPlatform.tokenHash, prefix: readOnlyPlatform.prefix, scope: 'read', createdById: 'admin1' }),
    base({ id: 'proj', tokenHash: projectTok.tokenHash, prefix: projectTok.prefix, scope: 'write', projectId: 'p1', createdById: 'admin1' }),
  ]
})

const ctx = (id: string, tokenId?: string) => ({ params: Promise.resolve(tokenId ? { id, tokenId } : { id }) }) as never
const req = (method: string, body?: unknown, bearer?: string, raw?: string) =>
  new Request('http://panel.test/api/projects/p1/tokens', {
    method,
    headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
    body: raw ?? (body === undefined ? undefined : JSON.stringify(body)),
  }) as never
const asSession = (id: string) => { w.session = { user: { id, email: `${id}@x.test` } } }
const liveProjectTokens = () => w.tokens.filter((t) => t.projectId === 'p1' && t.id !== 'proj')

describe('minting', () => {
  it('an organization admin mints a write token: shown once, stored only as a hash, audited', async () => {
    asSession('admin1')
    const res = await mintToken(req('POST', { name: ' deploy ', scope: 'write', expiresInDays: 30 }), ctx('p1'))
    expect(res.status).toBe(201)
    const body = await res.json()
    expect(body.token).toMatch(/^smbt_/)
    expect(body.record).toMatchObject({ name: 'deploy', scope: 'write' })
    expect(body.token.startsWith(body.record.prefix.replace('…', ''))).toBe(true)
    const stored = liveProjectTokens()
    expect(stored).toHaveLength(1)
    expect(stored[0]).toMatchObject({ projectId: 'p1', createdById: 'admin1', scope: 'write' })
    expect(JSON.stringify(stored[0])).not.toContain(body.token)
    expect(stored[0].tokenHash).not.toBe(body.token)
    const days = (stored[0].expiresAt!.getTime() - Date.now()) / 86_400_000
    expect(days).toBeGreaterThan(29.9)
    expect(days).toBeLessThan(30.1)
    expect(w.audits).toHaveLength(1)
    expect(w.audits[0]).toMatchObject({ action: 'project.api_token.created', actorId: 'admin1', targetId: 'p1' })
    expect(JSON.stringify(w.audits)).not.toContain(body.token)
  })

  it('expiry defaults to 90 days and is never absent', async () => {
    asSession('admin1')
    await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    const days = (liveProjectTokens()[0].expiresAt!.getTime() - Date.now()) / 86_400_000
    expect(Math.round(days)).toBe(90)
  })

  it('a platform admin token acts as its creator: allowed for an org admin, refused for a system admin outside the org', async () => {
    const ok = await mintToken(req('POST', { name: 'n', scope: 'write' }, platformMember.token), ctx('p1'))
    expect(ok.status).toBe(201)
    const no = await mintToken(req('POST', { name: 'n', scope: 'write' }, platform.token), ctx('p1'))
    expect(no.status).toBe(403)
    expect(liveProjectTokens()).toHaveLength(1)
  })

  it('a read-scope platform token cannot mint', async () => {
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }, readOnlyPlatform.token), ctx('p1'))
    expect(res.status).toBe(403)
  })

  it('a project token cannot mint, list or revoke tokens (no self-renewing credentials)', async () => {
    const mint = await mintToken(req('POST', { name: 'n', scope: 'read' }, projectTok.token), ctx('p1'))
    const list = await listTokens(req('GET', undefined, projectTok.token), ctx('p1'))
    const del = await revokeToken(req('DELETE', undefined, projectTok.token), ctx('p1', 'proj'))
    expect([mint.status, list.status, del.status]).toEqual([403, 403, 403])
    expect(w.tokens.find((t) => t.id === 'proj')!.revokedAt).toBeNull()
  })

  it.each([
    ['developer', 'dev'],
    ['viewer', 'viewer'],
  ])('a %s session cannot mint (needs project:update)', async (_n, id) => {
    asSession(id)
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(res.status).toBe(403)
    expect(liveProjectTokens()).toHaveLength(0)
  })

  it('unauthenticated: 401', async () => {
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(res.status).toBe(401)
  })

  it("another organization's project: 403 for an admin of o1 (IDOR)", async () => {
    asSession('admin1')
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p2'))
    expect(res.status).toBe(403)
    expect(w.tokens.filter((t) => t.projectId === 'p2')).toHaveLength(0)
  })

  it('an unknown project: 404', async () => {
    asSession('admin1')
    expect((await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('nope'))).status).toBe(404)
  })

  it('cannot mint a scope stronger than the minter: an admin whose custom role lacks env:write', async () => {
    w.members[0] = { organizationId: 'o1', userId: 'admin1', role: 'custom', customRole: { id: 'c', name: 'c', permissions: ['project:read', 'project:update'] } } as never
    asSession('admin1')
    const res = await mintToken(req('POST', { name: 'n', scope: 'write' }), ctx('p1'))
    expect(res.status).toBe(403)
    expect(liveProjectTokens()).toHaveLength(0)
    const read = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(read.status).toBe(201)
  })

  it.each([
    ['scope admin', { name: 'n', scope: 'admin' }],
    ['scope missing', { name: 'n' }],
    ['scope constructor', { name: 'n', scope: 'constructor' }],
    ['scope array', { name: 'n', scope: ['write'] }],
    ['scope upper case', { name: 'n', scope: 'WRITE' }],
    ['name missing', { scope: 'read' }],
    ['name empty', { name: '', scope: 'read' }],
    ['name blank', { name: '   ', scope: 'read' }],
    ['name number', { name: 7, scope: 'read' }],
    ['name 81 chars', { name: 'a'.repeat(81), scope: 'read' }],
    ['name with newline', { name: 'a\nb', scope: 'read' }],
    ['name with null byte', { name: 'a\u0000b', scope: 'read' }],
    ['name with bidi override', { name: 'a\u202Eb', scope: 'read' }],
    ['name with zero-width space', { name: 'a\u200Bb', scope: 'read' }],
    ['name with line separator', { name: 'a\u2028b', scope: 'read' }],
    ['name with lone surrogate', { name: 'a\uD800b', scope: 'read' }],
    ['expiry 0', { name: 'n', scope: 'read', expiresInDays: 0 }],
    ['expiry negative', { name: 'n', scope: 'read', expiresInDays: -1 }],
    ['expiry 366', { name: 'n', scope: 'read', expiresInDays: 366 }],
    ['expiry fraction', { name: 'n', scope: 'read', expiresInDays: 1.5 }],
    ['expiry string', { name: 'n', scope: 'read', expiresInDays: '30' }],
    ['expiry null', { name: 'n', scope: 'read', expiresInDays: null }],
    ['expiry Infinity as huge', { name: 'n', scope: 'read', expiresInDays: 1e309 }],
    ['unknown field projectId', { name: 'n', scope: 'read', projectId: 'p2' }],
    ['unknown field createdById', { name: 'n', scope: 'read', createdById: 'sys' }],
    ['unknown field revokedAt', { name: 'n', scope: 'read', revokedAt: null }],
    ['array body', [{ name: 'n', scope: 'read' }]],
    ['null body', null],
    ['string body', 'x'],
  ])('refuses %s with 400 and stores nothing', async (_n, body) => {
    asSession('admin1')
    const res = await mintToken(req('POST', body), ctx('p1'))
    expect(res.status).toBe(400)
    expect(liveProjectTokens()).toHaveLength(0)
    expect(w.audits).toHaveLength(0)
  })

  it('a body over the cap is a 413 and is not read to the end (the cap counts what arrives, not Content-Length)', async () => {
    asSession('admin1')
    let pulled = 0
    const chunk = new TextEncoder().encode('x'.repeat(64 * 1024))
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += chunk.byteLength
        if (pulled > 50 * 1024 * 1024) return controller.close()
        controller.enqueue(chunk)
      },
    })
    const request = new Request('http://panel.test/api/projects/p1/tokens', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
      duplex: 'half',
    } as RequestInit) as never
    const res = await mintToken(request, ctx('p1'))
    expect(res.status).toBe(413)
    expect(pulled).toBeLessThan(1024 * 1024)
    expect(liveProjectTokens()).toHaveLength(0)
  })

  it('a declared Content-Length over the cap is refused before anything is read', async () => {
    asSession('admin1')
    const request = new Request('http://panel.test/api/projects/p1/tokens', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': '999999' },
      body: '{}',
    }) as never
    expect((await mintToken(request, ctx('p1'))).status).toBe(413)
  })

  it('refuses an unparsable or empty body with 400', async () => {
    asSession('admin1')
    expect((await mintToken(req('POST', undefined, undefined, '{nope'), ctx('p1'))).status).toBe(400)
    expect((await mintToken(req('POST', undefined, undefined, ''), ctx('p1'))).status).toBe(400)
  })

  it('accepts unicode names (æøå, emoji) and counts characters, not UTF-16 units', async () => {
    asSession('admin1')
    const res = await mintToken(req('POST', { name: 'Udrulning æøå 🚀', scope: 'read' }), ctx('p1'))
    expect(res.status).toBe(201)
    const long = await mintToken(req('POST', { name: '🚀'.repeat(80), scope: 'read' }), ctx('p1'))
    expect(long.status).toBe(201)
  })

  it('stops at the live-token cap; revoked and expired ones do not count', async () => {
    asSession('admin1')
    const now = Date.now()
    for (let i = 0; i < PROJECT_TOKEN_MAX_LIVE - 2; i++) {
      w.tokens.push(base({ id: `l${i}`, projectId: 'p1', scope: 'read', expiresAt: new Date(now + 1e9) }))
    }
    w.tokens.push(base({ id: 'dead1', projectId: 'p1', scope: 'read', revokedAt: new Date() }))
    w.tokens.push(base({ id: 'dead2', projectId: 'p1', scope: 'read', expiresAt: new Date(now - 1000) }))
    // the fixture 'proj' token is the 50th-2... count: platform tokens have no projectId
    const open = PROJECT_TOKEN_MAX_LIVE - 1 - (PROJECT_TOKEN_MAX_LIVE - 2) // 'proj' + l* = cap-1 live
    expect(open).toBe(1)
    expect((await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))).status).toBe(201)
    const over = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(over.status).toBe(409)
  })

  it('a serialization conflict from a parallel mint is a retryable 409, not a 500', async () => {
    asSession('admin1')
    w.createFailsWith = { code: 'P2034' }
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(res.status).toBe(409)
  })

  it('an unexpected database error is a 500 that leaks nothing', async () => {
    asSession('admin1')
    w.createFailsWith = { code: 'XX000' }
    const res = await mintToken(req('POST', { name: 'n', scope: 'read' }), ctx('p1'))
    expect(res.status).toBe(500)
    expect(JSON.stringify(await res.json())).not.toMatch(/serialization|XX000|prisma/i)
  })
})

describe('listing', () => {
  it('lists this project\'s tokens without hashes, newest first; never another project\'s', async () => {
    w.tokens.push(base({ id: 'p2tok', projectId: 'p2', scope: 'read', name: 'other', createdAt: new Date(5) }))
    asSession('admin1')
    const res = await listTokens(req('GET'), ctx('p1'))
    expect(res.status).toBe(200)
    const { tokens } = await res.json()
    expect(tokens.map((t: { id: string }) => t.id)).toEqual(['proj'])
    expect(JSON.stringify(tokens)).not.toMatch(/tokenHash/)
    expect(JSON.stringify(tokens)).not.toContain(projectTok.tokenHash)
  })

  it.each([['dev'], ['viewer']])('a %s session is refused', async (id) => {
    asSession(id)
    expect((await listTokens(req('GET'), ctx('p1'))).status).toBe(403)
  })

  it('unauthenticated 401, other organization 403', async () => {
    expect((await listTokens(req('GET'), ctx('p1'))).status).toBe(401)
    asSession('admin1')
    expect((await listTokens(req('GET'), ctx('p2'))).status).toBe(403)
  })

  it('the account page list (platform /api/tokens) shows platform tokens only', async () => {
    const res = await listPlatformTokens(req('GET', undefined, platformMember.token))
    const { tokens } = await res.json()
    const ids = tokens.map((t: { id: string }) => t.id).sort()
    expect(ids).toEqual(['platm', 'platro'])
  })
})

describe('revoking', () => {
  it('revokes, keeps the row, audits, and is idempotent', async () => {
    asSession('admin1')
    const res = await revokeToken(req('DELETE'), ctx('p1', 'proj'))
    expect(res.status).toBe(200)
    const first = w.tokens.find((t) => t.id === 'proj')!.revokedAt
    expect(first).toBeInstanceOf(Date)
    expect(w.audits.map((a) => a.action)).toEqual(['project.api_token.revoked'])
    const again = await revokeToken(req('DELETE'), ctx('p1', 'proj'))
    expect(again.status).toBe(200)
    expect(w.tokens.find((t) => t.id === 'proj')!.revokedAt).toBe(first)
    expect(w.audits).toHaveLength(1)
  })

  it("another project's token id is a 404 and is left untouched (IDOR through a project id you control)", async () => {
    w.tokens.push(base({ id: 'p2tok', projectId: 'p2', scope: 'read' }))
    asSession('admin1')
    const res = await revokeToken(req('DELETE'), ctx('p1', 'p2tok'))
    expect(res.status).toBe(404)
    expect(w.tokens.find((t) => t.id === 'p2tok')!.revokedAt).toBeNull()
  })

  it('a platform token id is a 404 here too (this route manages project tokens only)', async () => {
    asSession('admin1')
    const res = await revokeToken(req('DELETE'), ctx('p1', 'platm'))
    expect(res.status).toBe(404)
    expect(w.tokens.find((t) => t.id === 'platm')!.revokedAt).toBeNull()
  })

  it.each([['dev'], ['viewer']])('a %s session is refused and the token lives', async (id) => {
    asSession(id)
    expect((await revokeToken(req('DELETE'), ctx('p1', 'proj'))).status).toBe(403)
    expect(w.tokens.find((t) => t.id === 'proj')!.revokedAt).toBeNull()
  })

  it('another organization\'s admin cannot revoke by naming their own project id... or this one', async () => {
    asSession('admin1')
    expect((await revokeToken(req('DELETE'), ctx('p2', 'proj'))).status).toBe(403)
    expect(w.tokens.find((t) => t.id === 'proj')!.revokedAt).toBeNull()
  })

  it('a revoked token stops working at once on the functions routes', async () => {
    asSession('admin1')
    await revokeToken(req('DELETE'), ctx('p1', 'proj'))
    w.session = null
    const { requireProjectAccess } = await import('../src/lib/project-tokens')
    const r = await requireProjectAccess(req('GET', undefined, projectTok.token), 'p1', 'project:read')
    expect(r.response?.status).toBe(403)
  })

  it('unauthenticated 401; unknown token id 404', async () => {
    expect((await revokeToken(req('DELETE'), ctx('p1', 'proj'))).status).toBe(401)
    asSession('admin1')
    expect((await revokeToken(req('DELETE'), ctx('p1', 'nope'))).status).toBe(404)
  })
})
