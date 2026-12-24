import { describe, expect, it } from 'vitest'
import { manifest } from './manifest'
import { discoverRoutes } from './routes'

/**
 * The guard that keeps the isolation suite honest: the list of routes is read from the code, so a
 * route added tomorrow fails here until somebody decides how it is attacked (or why it is exempt).
 */
describe('isolation coverage: every route is classified', () => {
  it('finds routes at all', async () => {
    expect((await discoverRoutes()).length).toBeGreaterThan(50)
  })

  it('has no route+method missing from the manifest', async () => {
    const missing = (await discoverRoutes()).map((r) => r.key).filter((k) => !(k in manifest))
    expect(missing, `Add these to tests/isolation/manifest.ts (kind + attack calls):\n${missing.join('\n')}`).toEqual([])
  })

  it('has no stale manifest entry for a route that no longer exists', async () => {
    const real = new Set((await discoverRoutes()).map((r) => r.key))
    const stale = Object.keys(manifest).filter((k) => !real.has(k))
    expect(stale, `Remove from tests/isolation/manifest.ts:\n${stale.join('\n')}`).toEqual([])
  })

  it('gives every non-exempt entry attack calls, and every exempt/public entry a reason', () => {
    const problems: string[] = []
    for (const [key, e] of Object.entries(manifest)) {
      if ((e.kind === 'exempt' || e.kind === 'public') && !e.reason) problems.push(`${key}: ${e.kind} without a reason`)
      if (e.kind !== 'exempt' && e.kind !== 'public' && !e.calls) problems.push(`${key}: ${e.kind} without attack calls`)
    }
    expect(problems).toEqual([])
  })
})
