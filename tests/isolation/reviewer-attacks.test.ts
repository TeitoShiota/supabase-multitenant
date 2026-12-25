import { readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { prisma } from '@/lib/db'
import { seedWorld, type Actor } from './fixture'
import { manifest } from './manifest'
import { discoverRoutes, invoke } from './routes'
import { req, resetCalls, signInAs } from './harness'

/**
 * Reviewer attack cases, round 1.
 * R1 and R2 are red until fixed; R3 and R4 pin suite gaps (red under the matching guard mutation).
 */
const routes = new Map((await discoverRoutes()).map((r) => [r.key, r]))

const PLATFORM_READ = ['GET api/tokens', 'GET api/platform/organizations', 'GET api/projects/[id]/credentials']
const PLATFORM_WRITE = ['POST api/platform/organizations']

describe('reviewer R1: a token outlives its creator being disabled', () => {
  for (const key of [...PLATFORM_READ, ...PLATFORM_WRITE]) {
    it(`${key}: refused once the minting admin is disabled`, async () => {
      const w = await seedWorld()
      await prisma.user.update({ where: { id: w.sysadmin.id }, data: { disabled: true } })
      signInAs(null)
      resetCalls()
      const p = await invoke(
        routes.get(key)!,
        {
          params: { id: w.A.project.id },
          body: key.startsWith('POST') ? { name: 'from-a-disabled-admin' } : undefined,
          headers: { authorization: `Bearer ${w.tokens.admin}` },
        },
        req
      )
      expect([401, 403, 404], `${key} answered ${p.status}`).toContain(p.status)
    })
  }
})

describe('reviewer R2: every attack call is one the entitled caller gets past (positive control)', () => {
  it('no attack call is refused for the entitled caller too', async () => {
    const vacuous: string[] = []
    for (const [key, e] of Object.entries(manifest)) {
      if (e.kind === 'exempt' || e.kind === 'public' || e.kind === 'self' || !e.calls || e.knownGap) continue
      const w0 = await seedWorld()
      const n = e.calls(w0.A, w0.B, w0).length
      for (let i = 0; i < n; i += 1) {
        const w = await seedWorld()
        const call = e.calls(w.A, w.B, w)[i]
        if (call.needsOwn) continue
        const platform = e.kind === 'platform' || e.kind === 'platform-wide' || /platform admin|admin \(|read \(/.test(e.guard)
        const ownerOnly = /owner/.test(e.guard) && e.kind !== 'tenant'
        let as: Actor | null = w.A.users.owner
        let headers: Record<string, string> = {}
        if (platform) {
          as = ownerOnly ? { ...w.sysadmin, role: 'owner' } : null
          if (ownerOnly) await prisma.user.update({ where: { id: w.sysadmin.id }, data: { role: 'owner' } })
          else headers = { authorization: `Bearer ${w.tokens.admin}` }
        }
        signInAs(as)
        resetCalls()
        const p = await invoke(routes.get(key)!, { ...call, headers: { ...(call.headers ?? {}), ...headers } }, req)
        if ((e.denied ?? [401, 403, 404]).includes(p.status)) vacuous.push(`${key} call#${i}: entitled caller also got ${p.status}`)
      }
    }
    expect(vacuous).toEqual([])
  }, 600_000)
})

describe('reviewer R3: a refused request writes nothing to DATA_PATH', () => {
  it('POST api/projects/[id]/functions by another org leaves the victim project tree unchanged', async () => {
    const w = await seedWorld()
    const tree = (dir: string): string[] => {
      const out: string[] = []
      const walk = (d: string) => {
        let names: string[] = []
        try {
          names = readdirSync(d)
        } catch {
          return
        }
        for (const n of names) {
          const p = path.join(d, n)
          const st = statSync(p)
          out.push(`${p}:${st.size}:${st.mtimeMs}`)
          if (st.isDirectory()) walk(p)
        }
      }
      walk(dir)
      return out.sort()
    }
    const root = process.env.DATA_PATH!
    const before = tree(root)
    signInAs(w.B.users.owner)
    resetCalls()
    await invoke(routes.get('POST api/projects/[id]/functions')!, { params: { id: w.A.project.id }, body: { name: 'evil', source: 'x' } }, req)
    // The suite must hash DATA_PATH alongside the DB; this case passes today only because the real
    // route checks first. Mutation (deployFunction before requireProjectPermission) must turn it red.
    expect(tree(root)).toEqual(before)
  })
})

describe('reviewer R4: a system administrator who is not the panel owner', () => {
  for (const key of ['PUT api/settings/panel-domain', 'DELETE api/settings/panel-domain', 'POST api/projects/initialize']) {
    it(`${key}: refused for users.role = admin`, async () => {
      const w = await seedWorld()
      signInAs(w.sysadmin)
      resetCalls()
      const p = await invoke(routes.get(key)!, { body: key.startsWith('PUT') ? { domain: 'evil.example.test' } : {} }, req)
      expect([401, 403, 404]).toContain(p.status)
    })
  }
})
