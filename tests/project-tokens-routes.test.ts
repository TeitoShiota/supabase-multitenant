import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * The eight handlers of the functions and env routes, each called by every kind of caller.
 * requireProjectAccess, access.ts, authz.ts and the route code are real; the database is an
 * in-memory world and the file/docker work behind the handlers is a spy.
 */
const w = vi.hoisted(() => ({
  session: null as null | { user: { id: string; email: string } },
  users: new Map<string, { id: string; email: string; role: string; disabled: boolean }>(),
  members: [] as Array<{ organizationId: string; userId: string; role: string; customRole: null }>,
  projects: new Map<string, { id: string; slug: string; name: string; status: string; organizationId: string | null; ownerId: string }>(),
  tokens: [] as Array<Record<string, unknown>>,
  effects: [] as string[],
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
    user: { findUnique: async ({ where }: { where: { id: string } }) => w.users.get(where.id) ?? null },
    project: { findUnique: async ({ where }: { where: { id: string } }) => w.projects.get(where.id) ?? null },
    organization: { findUnique: async ({ where }: { where: { id: string } }) => (where.id === 'o1' ? { id: 'o1', ownerId: 'owner' } : null) },
    organizationMember: {
      findUnique: async ({ where }: { where: { organizationId_userId: { organizationId: string; userId: string } } }) =>
        w.members.find((m) => m.organizationId === where.organizationId_userId.organizationId && m.userId === where.organizationId_userId.userId) ?? null,
    },
    projectEnvVar: { findMany: async () => { w.effects.push('read env'); return [{ key: 'K', value: 'v' }] } },
    projectFunctionSecret: { findMany: async () => { w.effects.push('read function secrets'); return [{ key: 'S', value: 's' }] } },
  },
}))
vi.mock('@/lib/project', () => ({
  updateProjectEnvVars: async () => { w.effects.push('write env'); return { success: true } },
  updateFunctionSecrets: async () => { w.effects.push('write function secrets'); return { success: true } },
}))
vi.mock('@/lib/edge-functions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/edge-functions')>()),
  listFunctions: async () => { w.effects.push('list functions'); return [] },
  sharedInfo: async () => ({ files: 0 }),
  deployFunction: async (_slug: string, name: string) => { w.effects.push('deploy function'); return { name, sizeBytes: 1 } },
  readFunctionSource: async () => { w.effects.push('read function'); return 'src' },
  functionLogs: async () => [],
  deleteFunction: async () => { w.effects.push('delete function') },
  restartFunctionsRuntime: async () => true,
}))
vi.mock('@/lib/access', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/access')>()),
  recordAudit: async (entry: Record<string, unknown>) => { w.audits.push(entry) },
}))

import { mintApiToken } from '../src/lib/api-tokens'
import { GET as listFns, POST as deployFn } from '../src/app/api/projects/[id]/functions/route'
import { GET as readFn, DELETE as deleteFn } from '../src/app/api/projects/[id]/functions/[name]/route'
import { GET as readFnEnv, POST as writeFnEnv } from '../src/app/api/projects/[id]/functions/env/route'
import { GET as readEnv, POST as writeEnv } from '../src/app/api/projects/[id]/env/route'

const tokens = {
  write: mintApiToken(),
  read: mintApiToken(),
  otherProject: mintApiToken(),
  platform: mintApiToken(),
  revoked: mintApiToken(),
  viewerWrite: mintApiToken(),
}
const row = (t: { tokenHash: string; prefix: string }, over: Record<string, unknown>) => ({
  id: `t-${t.prefix}`, name: 'ci', tokenHash: t.tokenHash, prefix: t.prefix, scope: 'write', projectId: 'p1',
  createdById: 'dev', revokedAt: null, expiresAt: null, ...over,
})

beforeEach(() => {
  w.session = null
  w.effects = []
  w.audits = []
  w.users = new Map([
    ['dev', { id: 'dev', email: 'dev@x.test', role: 'member', disabled: false }],
    ['viewer', { id: 'viewer', email: 'v@x.test', role: 'member', disabled: false }],
    ['sys', { id: 'sys', email: 'sys@x.test', role: 'admin', disabled: false }],
  ])
  w.members = [
    { organizationId: 'o1', userId: 'dev', role: 'developer', customRole: null },
    { organizationId: 'o1', userId: 'viewer', role: 'viewer', customRole: null },
  ]
  w.projects = new Map([
    ['p1', { id: 'p1', slug: 'one', name: 'One', status: 'active', organizationId: 'o1', ownerId: 'owner' }],
    ['p2', { id: 'p2', slug: 'two', name: 'Two', status: 'active', organizationId: 'o2', ownerId: 'owner2' }],
  ])
  w.tokens = [
    row(tokens.write, {}),
    row(tokens.read, { scope: 'read' }),
    row(tokens.otherProject, { projectId: 'p2' }),
    row(tokens.platform, { projectId: null, scope: 'admin', createdById: 'sys' }),
    row(tokens.revoked, { revokedAt: new Date(Date.now() - 1000) }),
    row(tokens.viewerWrite, { createdById: 'viewer' }),
  ]
})

type Handler = (request: never, ctx: { params: Promise<Record<string, string>> }) => Promise<Response>
interface Route {
  name: string
  handler: Handler
  method: string
  body?: unknown
  /** Needs `project:read` (read scope), or the write scope's permissions. */
  needs: 'read' | 'write'
  effect: string
  /** Route params besides id. */
  extra?: Record<string, string>
  status: number
}
const routes: Route[] = [
  { name: 'GET functions', handler: listFns as unknown as Handler, method: 'GET', needs: 'read', effect: 'list functions', status: 200 },
  { name: 'POST functions', handler: deployFn as unknown as Handler, method: 'POST', body: { name: 'hello', source: 'x' }, needs: 'write', effect: 'deploy function', status: 201 },
  { name: 'GET functions/[name]', handler: readFn as unknown as Handler, method: 'GET', needs: 'write', effect: 'read function', extra: { name: 'hello' }, status: 200 },
  { name: 'DELETE functions/[name]', handler: deleteFn as unknown as Handler, method: 'DELETE', needs: 'write', effect: 'delete function', extra: { name: 'hello' }, status: 200 },
  { name: 'GET functions/env', handler: readFnEnv as unknown as Handler, method: 'GET', needs: 'write', effect: 'read function secrets', status: 200 },
  { name: 'POST functions/env', handler: writeFnEnv as unknown as Handler, method: 'POST', body: { K: 'v' }, needs: 'write', effect: 'write function secrets', status: 200 },
  { name: 'GET env', handler: readEnv as unknown as Handler, method: 'GET', needs: 'write', effect: 'read env', status: 200 },
  { name: 'POST env', handler: writeEnv as unknown as Handler, method: 'POST', body: { K: 'v' }, needs: 'write', effect: 'write env', status: 200 },
]

function call(route: Route, opts: { bearer?: string; projectId?: string } = {}) {
  const headers: Record<string, string> = { 'content-type': 'application/json' }
  if (opts.bearer) headers.authorization = `Bearer ${opts.bearer}`
  const request = new Request('http://panel.test/api/projects/p1/x', {
    method: route.method,
    headers,
    body: route.body === undefined ? undefined : JSON.stringify(route.body),
  })
  return route.handler(request as never, { params: Promise.resolve({ id: opts.projectId ?? 'p1', ...(route.extra ?? {}) }) })
}

describe('the eight handlers take a project token or a session, and nothing else gets in', () => {
  for (const route of routes) {
    describe(route.name, () => {
      it('write token: does the work', async () => {
        const res = await call(route, { bearer: tokens.write.token })
        expect(res.status).toBe(route.status)
        expect(w.effects).toEqual([route.effect])
      })

      it(`read token: ${route.needs === 'read' ? 'does the work' : '403 and nothing happens'}`, async () => {
        const res = await call(route, { bearer: tokens.read.token })
        if (route.needs === 'read') {
          expect(res.status).toBe(route.status)
          expect(w.effects).toEqual([route.effect])
        } else {
          expect(res.status).toBe(403)
          expect(w.effects).toEqual([])
        }
      })

      it('write token of another project: 404, the same as an unknown project, nothing happens', async () => {
        const foreign = await call(route, { bearer: tokens.otherProject.token })
        const missing = await call(route, { bearer: tokens.write.token, projectId: 'nope' })
        expect(foreign.status).toBe(404)
        expect(missing.status).toBe(404)
        expect(await foreign.json()).toEqual(await missing.json())
        expect(w.effects).toEqual([])
      })

      it('write token used on the other project id: 404, nothing happens', async () => {
        const res = await call(route, { bearer: tokens.write.token, projectId: 'p2' })
        expect(res.status).toBe(404)
        expect(w.effects).toEqual([])
      })

      it('platform admin token: 403, nothing happens (a platform token is not given this way in)', async () => {
        const res = await call(route, { bearer: tokens.platform.token })
        expect(res.status).toBe(403)
        expect(w.effects).toEqual([])
      })

      it('revoked token, even beside a valid developer session: 403, nothing happens', async () => {
        w.session = { user: { id: 'dev', email: 'dev@x.test' } }
        const res = await call(route, { bearer: tokens.revoked.token })
        expect(res.status).toBe(403)
        expect(w.effects).toEqual([])
      })

      it('token minted by someone who is only a viewer: no more than a viewer may do', async () => {
        const res = await call(route, { bearer: tokens.viewerWrite.token })
        if (route.needs === 'read') expect(res.status).toBe(route.status)
        else expect(res.status).toBe(403)
        expect(w.effects).toEqual(route.needs === 'read' ? [route.effect] : [])
      })

      it('garbage bearer: 401, nothing happens', async () => {
        const res = await call(route, { bearer: 'smbt_' + 'x'.repeat(43) })
        expect(res.status).toBe(401)
        expect(w.effects).toEqual([])
      })

      it('no credential at all: 401, nothing happens', async () => {
        const res = await call(route)
        expect(res.status).toBe(401)
        expect(w.effects).toEqual([])
      })

      it('developer session still works exactly as before', async () => {
        w.session = { user: { id: 'dev', email: 'dev@x.test' } }
        const res = await call(route)
        expect(res.status).toBe(route.status)
        expect(w.effects).toEqual([route.effect])
      })

      it('viewer session is still refused what a viewer was refused before', async () => {
        w.session = { user: { id: 'viewer', email: 'v@x.test' } }
        const res = await call(route)
        if (route.needs === 'read') expect(res.status).toBe(route.status)
        else expect(res.status).toBe(403)
      })
    })
  }
})

describe('audit trail names the token behind a write', () => {
  const writers = routes.filter((r) => r.method !== 'GET')
  for (const route of writers) {
    it(`${route.name}: the entry carries the token id and the creator, and no value`, async () => {
      await call(route, { bearer: tokens.write.token })
      expect(w.audits).toHaveLength(1)
      const [entry] = w.audits
      expect(entry.actorId).toBe('dev')
      expect(entry.actorEmail).toBe('dev@x.test')
      expect((entry.metadata as Record<string, unknown>).viaToken).toBe(`t-${tokens.write.prefix}`)
      expect(JSON.stringify(entry)).not.toContain(tokens.write.token)
    })

    it(`${route.name}: a session write records no token id`, async () => {
      w.session = { user: { id: 'dev', email: 'dev@x.test' } }
      await call(route)
      expect(w.audits).toHaveLength(1)
      expect('viaToken' in ((w.audits[0].metadata as Record<string, unknown>) ?? {})).toBe(false)
    })
  }
})
