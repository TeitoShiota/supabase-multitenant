import { describe, expect, it } from 'vitest'
import { prisma } from '@/lib/db'
import { seedWorld, type Actor, type World } from './fixture'
import { manifest } from './manifest'
import { entitledFor, platformScope } from './entitled'
import { discoverRoutes, invoke } from './routes'
import { req, resetCalls, signInAs } from './harness'

/**
 * Reviewer attack cases, round 2: query scoping.
 *
 * The guard can be intact and a tenant still leak: the handler lets the entitled caller of tenant A
 * in, then reads with a WHERE that does not bind the rows to A (or binds them to nothing). The
 * attack suite only ever sends WRONG callers, and the positive control checks only that the RIGHT
 * caller is not refused. Neither looks at what the right caller gets back, so removing
 * `organizationId: orgId` from the audit query, or the owner check for a project with no
 * organization, leaves the suite green.
 *
 * R5: every GET the entitled caller of tenant A makes on A's own resources returns no canary of B.
 * R6: a project with no organization (created before organizations existed) is reachable only by
 *     its owner; every other signed-in user is refused on every tenant route, and it does not show up
 *     in their lists or search.
 */
const routes = new Map((await discoverRoutes()).map((r) => [r.key, r]))

describe('reviewer R5: the entitled caller of one tenant never reads the other tenant', () => {
  for (const [key, e] of Object.entries(manifest)) {
    if (!key.startsWith('GET ') || e.kind !== 'tenant' || !e.calls || e.knownGap) continue
    it(`${key}: tenant A's entitled caller gets none of tenant B's values`, async () => {
      const w = await seedWorld()
      const leaks: string[] = []
      // Calls rebuilt from tenant A alone, so every identifier in them is A's.
      for (const call of e.calls!(w.A, w.A, w)) {
        const who = entitledFor(e, w.A, w)
        signInAs(who.as)
        resetCalls()
        const p = await invoke(
          routes.get(key)!,
          { params: call.params, query: call.query, body: call.body, rawBody: call.rawBody, headers: { ...(call.headers ?? {}), ...who.headers } },
          req
        )
        const leaked = w.B.canaries.filter((c) => p.text.includes(c))
        if (leaked.length) leaks.push(`${JSON.stringify(call.params)} -> ${p.status}, ${leaked.length} value(s) of tenant B`)
      }
      expect(leaks, leaks.join('\n')).toEqual([])
    })
  }
})

/** Tenant A's project, moved out of its organization: what an upgraded panel has for old projects. */
async function legacyWorld(): Promise<World> {
  const w = await seedWorld()
  await prisma.project.update({ where: { id: w.A.project.id }, data: { organizationId: null } })
  return w
}

describe('reviewer R6: a project with no organization belongs to its owner only', () => {
  const strangers = (w: World): Array<[string, Actor]> => [
    ['other org owner', w.B.users.owner],
    ['former org admin of the project', w.A.users.admin],
    ['user in no organization', w.outsider],
  ]

  for (const [key, e] of Object.entries(manifest)) {
    if (e.kind !== 'tenant' || !e.calls || e.knownGap) continue
    if (!/\[id\]|\[projectId\]/.test(key) || e.entitled) continue
    if (platformScope(e.guard)) continue // platform/token routes: not org-scoped
    it(`${key}: refused for everybody but the owner`, async () => {
      const w = await legacyWorld()
      const problems: string[] = []
      for (const call of e.calls!(w.A, w.A, w)) {
        if (call.needsOwn) continue
        for (const [name, who] of strangers(w)) {
          signInAs(who)
          resetCalls()
          const p = await invoke(routes.get(key)!, { params: call.params, query: call.query, body: call.body, rawBody: call.rawBody, headers: call.headers }, req)
          if (![401, 403, 404].includes(p.status)) problems.push(`${name}: answered ${p.status}`)
          const leaked = w.A.canaries.filter((c) => p.text.includes(c))
          if (leaked.length) problems.push(`${name}: leaked ${leaked.length} value(s)`)
        }
      }
      expect(problems, problems.join('\n')).toEqual([])
    })
  }

  for (const key of ['GET api/projects', 'GET api/search']) {
    it(`${key}: does not list it for anybody but the owner`, async () => {
      const w = await legacyWorld()
      const problems: string[] = []
      for (const [name, who] of strangers(w)) {
        signInAs(who)
        resetCalls()
        const query = key.endsWith('search') ? `q=${encodeURIComponent(w.A.project.name.slice(0, 6))}` : undefined
        const p = await invoke(routes.get(key)!, { params: {}, query }, req)
        if (p.text.includes(w.A.project.id) || p.text.includes(w.A.project.name)) problems.push(`${name}: sees it (${p.status})`)
      }
      // positive control: the owner does see it
      signInAs(w.A.users.owner)
      const own = await invoke(routes.get(key)!, { params: {}, query: key.endsWith('search') ? `q=${encodeURIComponent(w.A.project.name.slice(0, 6))}` : undefined }, req)
      if (!own.text.includes(w.A.project.name)) problems.push(`owner does not see it (${own.status}): the check proves nothing`)
      expect(problems, problems.join('\n')).toEqual([])
    })
  }
})
