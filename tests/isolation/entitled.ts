import type { Actor, Tenant, World } from './fixture'
import type { Entry } from './manifest'

/**
 * Who IS entitled to a route, per guard flavour.
 *
 * An attack only proves something when the same call, from the entitled caller, gets past the
 * guard. Without that positive control a call that is refused for an unrelated reason (the function
 * does not exist, the id is a prefix, the header is not a token) passes the suite whatever the guard
 * does, and removing the guard stays green. `attack.test.ts` runs this control for every attack call.
 */
export interface Entitled {
  as: Actor | null
  headers: Record<string, string>
}

export const bearer = (token: string) => ({ authorization: `Bearer ${token}` })

/** `platform admin` / `platform read` / `admin` / `read`: the guard is the system role or an API token, never an org role. */
export function platformScope(guard: string): 'admin' | 'read' | null {
  if (!/platform|admin|read/.test(guard) || /^(org|backup|project|env|member|role|audit|analytics)/.test(guard)) return null
  if (/read/.test(guard) && !/admin/.test(guard)) return 'read'
  return 'admin'
}

export function entitledFor(entry: Entry, victim: Tenant, world: World): Entitled {
  if (entry.entitled) return entry.entitled(victim, world)
  if (entry.kind === 'platform' || (entry.kind === 'tenant' && platformScope(entry.guard))) {
    return { as: null, headers: bearer(world.tokens.admin) }
  }
  if (entry.kind === 'platform-wide') {
    return { as: /panel owner/.test(entry.guard) ? world.panelOwner : world.sysadmin, headers: {} }
  }
  return { as: victim.users.owner, headers: {} }
}
