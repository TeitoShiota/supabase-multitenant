import { beforeEach, describe, expect, it } from 'vitest'
import { permissionsForRole } from '@/lib/authz'
import { diskFingerprint, fingerprint, seedWorld, victimFingerprint, type Actor, type Tenant, type World } from './fixture'
import { manifest, type Call, type Entry } from './manifest'
import { bearer, entitledFor, platformScope } from './entitled'
import { discoverRoutes, invoke, type RouteRef } from './routes'
import { req, resetCalls, signInAs } from './harness'

/**
 * Control plane: a caller who is not entitled to a tenant's resource gets a refusal, and the refusal
 * has NO effect (no row changed, no file written, no shell/Docker/network call) and NO leak (no byte
 * of the other tenant in the answer).
 *
 * The class under test is "denied means denied", so every route is attacked with every kind of
 * wrong caller, not with one example:
 *   anonymous | a user in no org | the other org's owner/admin/developer/viewer |
 *   the same org's roles (and a custom role with no permission) that lack the route's permission |
 *   a platform administrator who is in no org | the panel owner on routes that are not theirs |
 *   a system administrator who is not the panel owner | a disabled account | every unusable API-token
 *   shape (revoked, expired, creator demoted/deleted/DISABLED, another admin's token on a route that
 *   is creator-only, malformed headers).
 * Each attacker aims the route at the victim directly AND with identifiers swapped in (own project in
 * the URL, victim's backup/role/invitation/member/project id elsewhere).
 *
 * Every attack call also has a POSITIVE CONTROL: the entitled caller makes the same call and must
 * not be refused. Otherwise a call refused for an unrelated reason (missing resource, malformed id)
 * passes whatever the guard does, and deleting the guard leaves the suite green.
 */

interface Attacker {
  name: string
  as: Actor | null
  headers?: Record<string, string>
  /** The session cookie outlived the account being disabled (the route's own check is what refuses). */
  stale?: boolean
  /** Needs a tenant of their own, so identifier-swap calls apply. */
  hasOwn: boolean
}

function permOf(guard: string): string | null {
  const m = /^([a-z]+:[a-z]+)/.exec(guard)
  return m ? m[1] : null
}

/** Garbage in the Authorization header, in every shape a client or an attacker could send. */
function malformedTokens(world: World): Record<string, Record<string, string>> {
  return {
    'token: empty bearer': { authorization: 'Bearer ' },
    'token: wrong scheme': { authorization: `Basic ${world.tokens.admin}` },
    'token: right prefix, random body': bearer('smbt_' + 'a'.repeat(48)),
    'token: not a token': bearer('not-a-token'),
    'token: 10 kB of junk': bearer('smbt_' + 'z'.repeat(10_000)),
    'token: unicode': bearer('smbt_æøå'),
    'token: another header casing': { Authorization: `bearer ${world.tokens.revoked}` },
  }
}

function attackersFor(entry: Entry, victim: Tenant, own: Tenant, world: World): Attacker[] {
  const out: Attacker[] = [
    { name: 'anonymous', as: null, hasOwn: false },
    { name: 'user in no organization', as: world.outsider, hasOwn: false },
    { name: `other org owner (${own.key})`, as: own.users.owner, hasOwn: true },
    { name: `other org admin (${own.key})`, as: own.users.admin, hasOwn: true },
    { name: `other org developer (${own.key})`, as: own.users.developer, hasOwn: true },
    { name: `other org viewer (${own.key})`, as: own.users.viewer, hasOwn: true },
  ]
  const guard = entry.guard
  const scope = platformScope(guard)

  if (entry.kind === 'tenant') {
    if (scope) {
      // Platform authority is `users.role`, never an org role: even the victim org's owner is refused.
      for (const r of ['owner', 'admin', 'developer', 'viewer'] as const) {
        out.push({ name: `own org ${r} (not a platform admin)`, as: victim.users[r], hasOwn: false })
      }
    } else if (guard.startsWith('org owner only')) {
      for (const r of ['admin', 'developer', 'viewer'] as const) {
        out.push({ name: `same org ${r} (not the owner)`, as: victim.users[r], hasOwn: false })
      }
    } else {
      const perm = permOf(guard)
      if (perm) {
        for (const r of ['viewer', 'developer', 'admin'] as const) {
          if (!permissionsForRole(r).includes(perm as never)) {
            out.push({ name: `same org ${r} (lacks ${perm})`, as: victim.users[r], hasOwn: false })
          }
        }
        // A custom role REPLACES the built-in set, so a member whose role holds only `org:read` lacks
        // everything else, including what a viewer has. Skipped for the one route that grants it.
        if (perm !== 'org:read') {
          out.push({ name: `same org member with a custom role holding only org:read (lacks ${perm})`, as: victim.narrow, hasOwn: false })
        }
      }
    }
    if (!scope) {
      // Platform authority is not org authority: a system administrator or the panel owner who is in
      // no organization reaches nothing of the tenant through the org guard.
      out.push({ name: 'platform admin (users.role admin) in no org', as: world.sysadmin, hasOwn: false })
      out.push({ name: 'panel owner (users.role owner) in no org', as: world.panelOwner, hasOwn: false })
    }
    // Whoever is entitled, once the account is switched off, is no one.
    out.push({ name: 'entitled org admin, account disabled', as: victim.disabledMember, hasOwn: false })

    // Project API tokens (ADR-0006). Another tenant's token must reach nothing of the victim, on any
    // tenant route, with or without a valid session beside it; the victim's own token only reaches
    // the routes that take one, and only with the scope they need.
    out.push({ name: "token: the other tenant's project token (write)", as: null, headers: bearer(own.projectTokens.write), hasOwn: false })
    out.push({ name: "token: the other tenant's project token, beside the other tenant's owner session", as: own.users.owner, headers: bearer(own.projectTokens.write), hasOwn: true })
    // Only where the token decides (a route that takes one, or a platform guard): on a session-only
    // route the entitled owner's session is, correctly, all that counts and the bearer is ignored.
    if (entry.projectToken || scope) {
      out.push({ name: "token: the other tenant's project token, beside the victim's owner session", as: victim.users.owner, headers: bearer(own.projectTokens.write), hasOwn: false })
    }
    if (!entry.projectToken) {
      out.push({ name: "token: the victim's own project token (this route does not take one)", as: null, headers: bearer(victim.projectTokens.write), hasOwn: false })
    } else {
      out.push({ name: "token: the victim's own project token, revoked", as: null, headers: bearer(victim.projectTokens.revoked), hasOwn: false })
      if (entry.projectToken === 'write') {
        out.push({ name: "token: the victim's own project token, read scope", as: null, headers: bearer(victim.projectTokens.read), hasOwn: false })
      }
    }
  }

  if (entry.kind === 'platform-wide') {
    // The nearest miss on a panel-owner-only route is another system administrator; on a system
    // administrator route it is an org owner (already in the base set).
    if (/panel owner/.test(guard)) {
      out.push({ name: 'system administrator (users.role admin), not the panel owner', as: world.sysadmin, hasOwn: false })
      out.push({ name: 'second system administrator (users.role admin), not the panel owner', as: world.otherSysadmin, hasOwn: false })
    }
  }

  if (entry.kind === 'platform' || entry.kind === 'platform-wide') {
    out.push({ name: 'system administrator, account disabled', as: world.disabledAdmin, hasOwn: false })
  }
  if (entry.recheckDisabled) {
    out.push({ name: 'system administrator, account disabled, session not yet refreshed', as: world.disabledAdmin, stale: true, hasOwn: false })
  }

  if (entry.kind === 'platform' || (entry.kind === 'tenant' && scope)) {
    const sc = entry.kind === 'platform' ? platformScope(guard) : scope
    out.push({ name: 'token: revoked', as: null, headers: bearer(world.tokens.revoked), hasOwn: false })
    out.push({ name: 'token: expired', as: null, headers: bearer(world.tokens.expired), hasOwn: false })
    out.push({ name: 'token: creator demoted since minting', as: null, headers: bearer(world.tokens.demotedCreator), hasOwn: false })
    out.push({ name: 'token: creator deleted', as: null, headers: bearer(world.tokens.deletedCreator), hasOwn: false })
    out.push({ name: 'token: creator disabled since minting', as: null, headers: bearer(world.tokens.disabledCreator), hasOwn: false })
    for (const [name, headers] of Object.entries(malformedTokens(world))) out.push({ name, as: null, headers, hasOwn: false })
    // A token beats a session: a valid-looking session must not rescue an unusable token.
    out.push({ name: 'token: revoked, with a platform admin session', as: world.sysadmin, headers: bearer(world.tokens.revoked), hasOwn: false })
    out.push({ name: 'token: creator disabled, with a platform admin session', as: world.sysadmin, headers: bearer(world.tokens.disabledCreator), hasOwn: false })
    if (sc === 'admin') out.push({ name: 'token: read scope on an admin route', as: null, headers: bearer(world.tokens.read), hasOwn: false })
    // A valid token of another administrator is entitled to the route, not to this creator's resource.
    if (entry.creatorOnly) out.push({ name: "token: another administrator's (not the creator)", as: null, headers: bearer(world.tokens.otherAdmin), hasOwn: false })
  }
  return out
}

function describeCall(c: Call): string {
  return JSON.stringify({ ...c.params, q: c.query, b: c.body ? 'body' : undefined, h: c.headers ? Object.keys(c.headers) : undefined })
}

const routes = await discoverRoutes()
const byKey = new Map<string, RouteRef>(routes.map((r) => [r.key, r]))
const guarded = Object.entries(manifest).filter(([, e]) => e.kind !== 'exempt' && e.kind !== 'public')

let world: World

beforeEach(async () => {
  world = await seedWorld()
})

const ALL_DENIED = [401, 403, 404]

for (const [key, entry] of guarded) {
  const ref = byKey.get(key)
  if (!ref) continue

  for (const direction of ['A', 'B'] as const) {
    const label = `${key} [victim ${direction}]${entry.knownGap ? ' (KNOWN GAP)' : ''}`

    describe(label, () => {
      const run = async () => {
        const victim = world[direction]
        const own = world[direction === 'A' ? 'B' : 'A']
        const problems: string[] = []
        for (const attacker of attackersFor(entry, victim, own, world)) {
          for (const call of entry.calls!(victim, own, world)) {
            if (call.needsOwn && !attacker.hasOwn) continue
            signInAs(attacker.as, { stale: attacker.stale })
            resetCalls()
            const before = entry.kind === 'self' ? await victimFingerprint(victim) : (await fingerprint()) + diskFingerprint()
            const probe = await invoke(
              ref,
              {
                params: call.params,
                query: call.query,
                body: call.body,
                rawBody: call.rawBody,
                headers: { ...(call.headers ?? {}), ...(attacker.headers ?? {}) },
              },
              req
            )
            const after = entry.kind === 'self' ? await victimFingerprint(victim) : (await fingerprint()) + diskFingerprint()
            const where = `${attacker.name} -> ${describeCall(call)}`
            const denied = entry.denied ?? ALL_DENIED

            const selfKind = entry.kind === 'self'
            if (!selfKind) {
              if (probe.threw) problems.push(`${where}: handler threw: ${probe.threw}`)
              else if (!denied.includes(probe.status)) problems.push(`${where}: answered ${probe.status}, expected one of ${denied.join('/')}`)
            } else if (attacker.as === null && ![401].includes(probe.status)) {
              problems.push(`${where}: anonymous got ${probe.status}, expected 401`)
            }
            if (before !== after) problems.push(`${where}: database or DATA_PATH changed`)
            const effects = entry.allowEffects ? probe.effects.filter((e) => !entry.allowEffects!.test(e)) : probe.effects
            if (effects.length) problems.push(`${where}: side effects ${effects.join(' | ')}`)
            const okLeak = entry.allowLeak?.(victim) ?? []
            const leaked = victim.canaries.filter((c) => !okLeak.includes(c) && probe.text.includes(c))
            if (leaked.length) problems.push(`${where}: response leaked ${leaked.length} value(s) of the other tenant`)
          }
        }
        return problems
      }

      if (entry.knownGap) {
        // Passes while the hole is open (so CI stays green and the report names it); the day the route
        // is fixed this starts failing and forces the `knownGap` marker out of the manifest.
        it.fails(`OPEN GAP: ${entry.knownGap}`, async () => {
          const problems = await run()
          expect(problems.length, problems.slice(0, 6).join('\n')).toBe(0)
        })
      } else {
        it('refuses every wrong caller, with no effect and no leak', async () => {
          const problems = await run()
          expect(problems.length, problems.slice(0, 6).join('\n')).toBe(0)
        })
      }
    })
  }
}

/**
 * Positive control. The refusals above only mean something if the same call, made by the caller the
 * guard is written for, is NOT refused. A call that is refused for an unrelated reason (the function
 * does not exist, the id is a prefix, the token header is empty) passes every attack whatever the
 * guard does, so removing the guard would leave the suite green.
 *
 * Calls that mix in the attacker's own resource (`needsOwn`) are rebuilt from one tenant, so the
 * entitled caller owns every identifier in them.
 */
describe('positive control: the entitled caller gets past the guard on every attack call', () => {
  for (const [key, entry] of guarded) {
    const ref = byKey.get(key)
    if (!ref || entry.kind === 'self') continue
    it(`${key}`, async () => {
      const count = entry.calls!(world.A, world.B, world).length
      const vacuous: string[] = []
      for (let i = 0; i < count; i += 1) {
        const w = await seedWorld()
        const raw = entry.calls!(w.A, w.B, w)[i]
        const call = raw.needsOwn ? entry.calls!(w.A, w.A, w)[i] : raw
        const who = entitledFor(entry, w.A, w)
        signInAs(who.as)
        resetCalls()
        const probe = await invoke(
          ref,
          { params: call.params, query: call.query, body: call.body, rawBody: call.rawBody, headers: { ...(call.headers ?? {}), ...who.headers } },
          req
        )
        // Past the guard = an answer that is not a refusal, OR proof the handler reached the shell /
        // Docker / network edge the suite blocks (it then hangs or throws there, which is not a refusal).
        const reachedEdge = probe.effects.length > 0 || /isolation suite/.test(probe.threw ?? '')
        const refused = (entry.denied ?? ALL_DENIED).includes(probe.status) && !reachedEdge
        if (refused || (probe.threw && !reachedEdge)) {
          vacuous.push(`call #${i} ${describeCall(call)}: entitled caller got ${probe.threw ? `a throw (${probe.threw})` : probe.status}`)
        }
      }
      expect(vacuous, `these attack calls would be refused for anyone, so they prove nothing:\n${vacuous.join('\n')}`).toEqual([])
    }, 120_000)
  }
})
