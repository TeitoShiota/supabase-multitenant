import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * requireProjectAccess: a session OR a project-scoped API token, for one project, for the
 * permissions its scope allows, for as long as its creator still holds them.
 *
 * The prisma double is an in-memory world; access.ts, authz.ts and project-tokens.ts are real.
 */
const w = vi.hoisted(() => ({
  session: null as null | { user: { id: string; email: string } },
  users: new Map<string, { id: string; email: string; role: string; disabled: boolean }>(),
  orgs: new Map<string, { id: string; ownerId: string }>(),
  members: [] as Array<{ organizationId: string; userId: string; role: string; customRole: null | { id: string; name: string; permissions: string[] } }>,
  projects: new Map<string, { id: string; slug: string; name: string; status: string; organizationId: string | null; ownerId: string }>(),
  tokens: [] as Array<Record<string, unknown>>,
  updates: [] as string[],
  updateFails: false,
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
      update: async ({ where }: { where: { id: string } }) => {
        if (w.updateFails) throw new Error('db down')
        w.updates.push(where.id)
        return {}
      },
    },
    user: { findUnique: async ({ where }: { where: { id: string } }) => w.users.get(where.id) ?? null },
    project: { findUnique: async ({ where }: { where: { id: string } }) => w.projects.get(where.id) ?? null },
    organization: { findUnique: async ({ where }: { where: { id: string } }) => w.orgs.get(where.id) ?? null },
    organizationMember: {
      findUnique: async ({ where }: { where: { organizationId_userId: { organizationId: string; userId: string } } }) =>
        w.members.find(
          (m) => m.organizationId === where.organizationId_userId.organizationId && m.userId === where.organizationId_userId.userId
        ) ?? null,
    },
  },
}))

import { hashApiToken, mintApiToken } from '../src/lib/api-tokens'
import { PROJECT_TOKEN_SCOPES, requireProjectAccess, scopePermissions } from '../src/lib/project-tokens'

const token = mintApiToken()
const other = mintApiToken()

function seed() {
  w.session = null
  w.updates = []
  w.updateFails = false
  w.users = new Map([
    ['admin', { id: 'admin', email: 'admin@x.test', role: 'member', disabled: false }],
    ['dev', { id: 'dev', email: 'dev@x.test', role: 'member', disabled: false }],
    ['viewer', { id: 'viewer', email: 'viewer@x.test', role: 'member', disabled: false }],
    ['stranger', { id: 'stranger', email: 's@x.test', role: 'member', disabled: false }],
    ['sys', { id: 'sys', email: 'sys@x.test', role: 'admin', disabled: false }],
  ])
  w.orgs = new Map([
    ['o1', { id: 'o1', ownerId: 'owner' }],
    ['o2', { id: 'o2', ownerId: 'owner2' }],
  ])
  w.members = [
    { organizationId: 'o1', userId: 'admin', role: 'admin', customRole: null },
    { organizationId: 'o1', userId: 'dev', role: 'developer', customRole: null },
    { organizationId: 'o1', userId: 'viewer', role: 'viewer', customRole: null },
  ]
  w.projects = new Map([
    ['p1', { id: 'p1', slug: 'one', name: 'One', status: 'active', organizationId: 'o1', ownerId: 'owner' }],
    ['p2', { id: 'p2', slug: 'two', name: 'Two', status: 'active', organizationId: 'o2', ownerId: 'owner2' }],
    ['legacy', { id: 'legacy', slug: 'legacy', name: 'Legacy', status: 'active', organizationId: null, ownerId: 'dev' }],
  ])
  w.tokens = []
}

function row(over: Record<string, unknown> = {}) {
  return {
    id: 't1',
    name: 'ci',
    tokenHash: token.tokenHash,
    prefix: token.prefix,
    scope: 'write',
    projectId: 'p1',
    createdById: 'dev',
    revokedAt: null,
    expiresAt: null,
    ...over,
  }
}

const call = (permission: Parameters<typeof requireProjectAccess>[2], projectId = 'p1', bearer: string | null = token.token) =>
  requireProjectAccess(
    new Request('http://panel.test/x', { headers: bearer ? { authorization: `Bearer ${bearer}` } : {} }) as never,
    projectId,
    permission
  )

async function status(result: Awaited<ReturnType<typeof call>>): Promise<number | 'ok'> {
  return result.response ? result.response.status : 'ok'
}

beforeEach(seed)

describe('scope -> permissions is an allowlist', () => {
  it('read is project:read only; write adds deploy and env; nothing else exists', () => {
    expect([...PROJECT_TOKEN_SCOPES]).toEqual(['read', 'write'])
    expect(scopePermissions('read')).toEqual(['project:read'])
    expect([...scopePermissions('write')].sort()).toEqual(['env:read', 'env:write', 'project:deploy', 'project:read'])
  })

  it.each(['admin', '', 'WRITE', ' write', 'constructor', '__proto__', 'toString', 'hasOwnProperty', 'write\n', 'read,write'])(
    'an unknown scope %j grants nothing',
    (scope) => {
      expect(scopePermissions(scope)).toEqual([])
    }
  )
})

describe('a project token', () => {
  it('write scope, creator is a developer: the seven route permissions pass', async () => {
    w.tokens = [row()]
    for (const permission of ['project:read', 'project:deploy', 'env:read', 'env:write'] as const) {
      const r = await call(permission)
      expect(await status(r), permission).toBe('ok')
    }
    const ok = await call('env:write')
    expect(ok.response).toBeUndefined()
    expect(ok.project).toMatchObject({ id: 'p1', slug: 'one', organizationId: 'o1' })
    // The audit trail names the person behind the token and the token itself.
    expect(ok.session).toEqual({ user: { id: 'dev', email: 'dev@x.test' } })
    expect(ok.tokenId).toBe('t1')
  })

  it('read scope: project:read passes, everything that changes or reveals does not (403)', async () => {
    w.tokens = [row({ scope: 'read' })]
    expect(await status(await call('project:read'))).toBe('ok')
    for (const permission of ['project:deploy', 'env:read', 'env:write', 'project:update', 'project:delete', 'db:sql', 'backup:restore'] as const) {
      expect(await status(await call(permission)), permission).toBe(403)
    }
  })

  it('write scope still stops at its allowlist: no project:update, db:sql, project:delete, backup:*', async () => {
    w.tokens = [row({ createdById: 'admin' })]
    for (const permission of ['project:update', 'project:delete', 'db:sql', 'backup:create', 'backup:restore', 'member:invite', 'system:manage'] as const) {
      expect(await status(await call(permission)), permission).toBe(403)
    }
  })

  it('is bound to one project: another project id answers exactly like a project that does not exist', async () => {
    w.tokens = [row()]
    const foreign = await call('env:read', 'p2')
    const missing = await call('env:read', 'no-such-project')
    expect(foreign.response?.status).toBe(404)
    expect(missing.response?.status).toBe(404)
    expect(await foreign.response!.json()).toEqual(await missing.response!.json())
    expect(w.updates).toEqual([])
  })

  it('a token minted for a project that was later moved to another organization follows the project, not the old org', async () => {
    w.tokens = [row()]
    w.projects.set('p1', { ...w.projects.get('p1')!, organizationId: 'o2' })
    // dev is not a member of o2: the creator's authority is judged in the project's CURRENT org.
    expect(await status(await call('env:read'))).toBe(403)
  })

  it('a platform token (no project) is not a way in here', async () => {
    w.tokens = [row({ projectId: null, scope: 'admin', createdById: 'sys' })]
    const r = await call('env:read')
    expect(r.response?.status).toBe(403)
    expect(w.updates).toEqual([])
  })

  it.each([
    ['revoked', { revokedAt: new Date(Date.now() - 1000) }],
    ['expired', { expiresAt: new Date(Date.now() - 1000) }],
    ['scope admin (not a project scope)', { scope: 'admin' }],
    ['scope empty', { scope: '' }],
    ['scope constructor', { scope: 'constructor' }],
    ['scope null', { scope: null }],
  ])('%s: 403, never stamped as used', async (_name, over) => {
    w.tokens = [row(over)]
    expect(await status(await call('env:read'))).toBe(403)
    expect(w.updates).toEqual([])
  })

  it('a token that expires in the future still works; expiry is judged now, not at mint time', async () => {
    w.tokens = [row({ expiresAt: new Date(Date.now() + 60_000) })]
    expect(await status(await call('env:read'))).toBe('ok')
  })

  it('an unknown token is 401 (not signed in), not 403', async () => {
    w.tokens = [row()]
    expect(await status(await call('env:read', 'p1', other.token))).toBe(401)
  })

  it('stamps lastUsedAt only on success, and a failing stamp does not fail the request', async () => {
    w.tokens = [row()]
    w.updateFails = true
    expect(await status(await call('env:read'))).toBe('ok')
    w.updateFails = false
    await call('env:read')
    expect(w.updates).toEqual(['t1'])
    await call('env:read', 'p2')
    expect(w.updates).toEqual(['t1'])
  })
})

describe('the creator\'s authority is re-read on every use', () => {
  const cases: Array<[string, () => void, Record<string, unknown>, number | 'ok']> = [
    ['developer in the org', () => undefined, {}, 'ok'],
    ['demoted to viewer: write permissions gone', () => { w.members[1].role = 'viewer' }, {}, 403],
    ['removed from the org', () => { w.members.splice(1, 1) }, {}, 403],
    ['account disabled', () => { w.users.get('dev')!.disabled = true }, {}, 403],
    ['account deleted', () => { w.users.delete('dev') }, {}, 403],
    ['created by nobody (creator row deleted: createdById null)', () => undefined, { createdById: null }, 403],
    ['custom role without env:write', () => { w.members[1].customRole = { id: 'c', name: 'c', permissions: ['project:read', 'env:read', 'project:deploy'] } }, {}, 403],
    ['never a member', () => undefined, { createdById: 'stranger' }, 403],
    ['a system administrator who is in no org (platform rights are not org rights)', () => undefined, { createdById: 'sys' }, 403],
    ['member of another org only', () => { w.members.push({ organizationId: 'o2', userId: 'stranger', role: 'owner', customRole: null }) }, { createdById: 'stranger' }, 403],
    ['the org owner without a membership row', () => undefined, { createdById: 'owner' }, 403 /* no such user row */],
  ]
  for (const [name, mutate, over, expected] of cases) {
    it(`${name}: ${expected === 'ok' ? 'accepted' : 'refused with ' + expected}`, async () => {
      w.tokens = [row(over)]
      mutate()
      expect(await status(await call('env:write'))).toBe(expected)
    })
  }

  it('the organization owner (no membership row) keeps the token working', async () => {
    w.users.set('owner', { id: 'owner', email: 'o@x.test', role: 'member', disabled: false })
    w.tokens = [row({ createdById: 'owner' })]
    expect(await status(await call('env:write'))).toBe('ok')
  })

  it('a project with no organization is reachable only by its owner\'s token', async () => {
    w.tokens = [row({ projectId: 'legacy', createdById: 'dev' })]
    expect(await status(await call('env:write', 'legacy'))).toBe('ok')
    w.tokens = [row({ projectId: 'legacy', createdById: 'admin' })]
    expect(await status(await call('env:write', 'legacy'))).toBe(403)
  })

  it('a token is never stronger than its creator: a read-scope token of a developer cannot write, a write token of a viewer cannot either', async () => {
    w.tokens = [row({ createdById: 'viewer' })]
    expect(await status(await call('project:read'))).toBe('ok')
    expect(await status(await call('env:read'))).toBe(403)
    expect(await status(await call('project:deploy'))).toBe(403)
  })
})

describe('token versus session', () => {
  it('a bad token is not rescued by a valid session (the token decides)', async () => {
    w.session = { user: { id: 'dev', email: 'dev@x.test' } }
    w.tokens = [row({ revokedAt: new Date(Date.now() - 1000) })]
    expect(await status(await call('env:read'))).toBe(403)
    w.tokens = []
    expect(await status(await call('env:read'))).toBe(401)
  })

  it('no bearer: the panel session and the organization role decide, as before', async () => {
    w.session = { user: { id: 'dev', email: 'dev@x.test' } }
    const ok = await call('env:write', 'p1', null)
    expect(ok.response).toBeUndefined()
    expect(ok.tokenId).toBeUndefined()
    w.session = { user: { id: 'viewer', email: 'viewer@x.test' } }
    expect(await status(await call('env:write', 'p1', null))).toBe(403)
    w.session = null
    expect(await status(await call('env:write', 'p1', null))).toBe(401)
  })

  it('a session user of another org is refused exactly as requireProjectPermission refuses them', async () => {
    w.session = { user: { id: 'stranger', email: 's@x.test' } }
    expect(await status(await call('env:read', 'p1', null))).toBe(403)
  })

  it.each([
    ['Basic auth', 'Basic abc'],
    ['a bearer that is not ours', 'Bearer eyJhbGciOi.payload.sig'],
    ['an empty bearer', 'Bearer '],
  ])('%s is not a token: the request falls through to the session path', async (_n, header) => {
    w.session = { user: { id: 'dev', email: 'dev@x.test' } }
    const r = await requireProjectAccess(
      new Request('http://panel.test/x', { headers: { authorization: header } }) as never,
      'p1',
      'env:read'
    )
    expect(r.response).toBeUndefined()
    expect(r.tokenId).toBeUndefined()
  })

  it('a token in the header is matched on its hash: a one-character change is an unknown token', async () => {
    w.tokens = [row()]
    const flipped = token.token.slice(0, -1) + (token.token.endsWith('a') ? 'b' : 'a')
    expect(await status(await call('env:read', 'p1', flipped))).toBe(401)
    expect(hashApiToken(flipped)).not.toBe(token.tokenHash)
  })
})
