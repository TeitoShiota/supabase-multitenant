// Reviewer attack cases, round 2 (execution lens). Each case either pins a defect found by running
// the branch (fails until fixed) or proves an attack holds (guards against a regression).
import { readFileSync, readdirSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { load } from 'js-yaml'
import bcrypt from 'bcryptjs'
import { describe, expect, it } from 'vitest'
import { authorizeCredentials } from '@/lib/credentials-login'
import { clientIp, throttleKey } from '@/lib/login-throttle'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')
const read = (p: string) => readFileSync(join(root, p), 'utf8')

type Rule = { source: string; has?: unknown[]; missing?: unknown[]; headers: { key: string; value: string }[] }

/** Headers Next would add, using its own matcher and the config's caseSensitiveRoutes setting. */
async function responseHeaders(pathname: string, reqHeaders: Record<string, string> = {}) {
  const prev = process.env.NODE_ENV
  ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
  let rules: Rule[]
  let caseSensitive = false
  try {
    delete require.cache[require.resolve(join(root, 'next.config.js'))]
    const cfg = require(join(root, 'next.config.js'))
    caseSensitive = !!cfg.experimental?.caseSensitiveRoutes
    rules = await cfg.headers()
  } finally {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = prev
  }
  const { getPathMatch } = require('next/dist/shared/lib/router/utils/path-match')
  const { matchHas } = require('next/dist/shared/lib/router/utils/prepare-destination')
  const { modifyRouteRegex } = require('next/dist/lib/redirect-status')
  const req = { headers: reqHeaders }
  const out: Record<string, string> = {}
  for (const rule of rules) {
    const match = getPathMatch(rule.source, {
      strict: true,
      removeUnnamedParams: true,
      regexModifier: (re: string) => modifyRouteRegex(re),
      sensitive: caseSensitive, // what Next passes from experimental.caseSensitiveRoutes
    })
    if (!match(pathname)) continue
    if ((rule.has || rule.missing) && !matchHas(req, {}, rule.has, rule.missing)) continue
    for (const h of rule.headers) out[h.key.toLowerCase()] = h.value
  }
  return out
}

describe('round 2: real-database tests can run side by side (CI runs test files in parallel)', () => {
  // login-throttle-db.test.ts wiped and counted the WHOLE table while the time-zone cases in
  // login-hardening-attacks.test.ts were mid-run on the same database: with TEST_DATABASE_URL set,
  // `npm test` failed in about a third of runs (Tokyo case "6th attempt allowed", purge "count 0").
  it('no test deletes or counts every login_throttles row', () => {
    const offenders: string[] = []
    for (const f of readdirSync(join(root, 'tests')).filter((n) => n.endsWith('.ts'))) {
      const src = read(join('tests', f))
      if (/loginThrottle\.(deleteMany|count)\(\s*\)/.test(src)) offenders.push(f)
      if (/(DELETE\s+FROM|TRUNCATE)\s+"?login_throttles"?\s*(;|`|$)/i.test(src)) offenders.push(f)
    }
    expect(offenders).toEqual([])
  })
})

describe('round 2: CI really feeds the database to the test step', () => {
  type Step = { name?: string; run?: string; env?: Record<string, string> }
  const wf = load(read('.github/workflows/ci.yml')) as {
    jobs: { validate: { services?: Record<string, { image: string }>; steps: Step[] } }
  }
  const steps = wf.jobs.validate.steps
  it('TEST_DATABASE_URL is on the step that runs npm test, after a db push to the same database', () => {
    expect(wf.jobs.validate.services?.postgres?.image).toMatch(/^postgres:/)
    const test = steps.findIndex((s) => /^npm (run )?test\b/.test(s.run ?? ''))
    const push = steps.findIndex((s) => /prisma db push/.test(s.run ?? ''))
    expect(test).toBeGreaterThan(-1)
    expect(push).toBeGreaterThan(-1)
    expect(push).toBeLessThan(test)
    const url = steps[test].env?.TEST_DATABASE_URL
    expect(url).toMatch(/^postgres(ql)?:\/\//)
    expect(steps[push].env?.DATABASE_URL).toBe(url)
  })
})

describe('round 2: security headers', () => {
  // Next matches header sources case-insensitively, but the app router is case-sensitive: so
  // /GATEWAY/STUDIO/x is not Studio, it is the panel's own 404 page, and it must keep the panel CSP.
  it.each(['/GATEWAY/STUDIO/x', '/Gateway/Studio/x', '/gateway/STUDIO'])('%s is a panel page and keeps the CSP', async (p) => {
    const h = await responseHeaders(p)
    expect(h['content-security-policy']).toMatch(/frame-ancestors 'none'/)
    expect(h['x-frame-options']).toBe('DENY')
  })

  it('real Studio paths still skip the panel CSP but keep DENY', async () => {
    const h = await responseHeaders('/gateway/studio/acme/project/default')
    expect(h['content-security-policy']).toBeUndefined()
    expect(h['x-frame-options']).toBe('DENY')
  })
})

describe('round 2: throttle keys', () => {
  // src/auth.ts accepts AUTH_SECRET, NEXTAUTH_SECRET or SERVICE_PASSWORD_NEXTAUTHSECRET. If the
  // throttle ignores the third, its HMAC key is the empty string and a leaked table can be checked
  // against a list of known addresses, which is what the HMAC is there to stop.
  it('uses the same secret sources as the session (SERVICE_PASSWORD_NEXTAUTHSECRET too)', () => {
    const names = ['AUTH_SECRET', 'NEXTAUTH_SECRET', 'SERVICE_PASSWORD_NEXTAUTHSECRET'] as const
    const saved = Object.fromEntries(names.map((n) => [n, process.env[n]]))
    try {
      for (const n of names) delete process.env[n]
      const unkeyed = throttleKey('email', 'victim@example.com')
      process.env.SERVICE_PASSWORD_NEXTAUTHSECRET = 'reviewer-throwaway-value'
      expect(throttleKey('email', 'victim@example.com')).not.toBe(unkeyed)
    } finally {
      for (const n of names) {
        if (saved[n] === undefined) delete process.env[n]
        else process.env[n] = saved[n]
      }
    }
  })

  it('more trusted hops than X-Forwarded-For entries gives no IP (no crash, no client-chosen bucket)', () => {
    expect(clientIp(new Headers({ 'x-forwarded-for': '198.51.100.9' }), 2)).toBeNull()
    expect(clientIp(new Headers({ 'x-forwarded-for': '6.6.6.6, 198.51.100.9' }), 2)).toBe('6.6.6.6')
  })
})

describe('round 2: login page', () => {
  it('the lockout message does not promise a fixed 15-minute wait (the lock may have less left)', () => {
    const src = read('src/app/auth/login/page.tsx')
    expect(src).not.toMatch(/Wait 15 minutes/i)
    expect(src).toMatch(/too_many_attempts/)
  })
})

describe('round 2: the address registered is the address that signs in', () => {
  // Register normalises with trim + toLowerCase; sign-in must look up exactly the same string, also
  // for non-ASCII case mappings that change the length (İ -> i̇) and for Danish letters.
  it.each(['  ÆBLE@Example.DK ', 'İnfo@Example.com', '\tØRESTAD@x.dk\n', 'Straße@EXAMPLE.de'])('%j', async (raw) => {
    const registered = raw.trim().toLowerCase()
    const seen: string[] = []
    const hash = await bcrypt.hash('correct horse battery', 4)
    const r = await authorizeCredentials(
      { email: raw, password: 'correct horse battery' },
      { headers: new Headers() },
      {
        store: createMemoryThrottleStore().store,
        compare: (p, h) => bcrypt.compare(p, h),
        dummyHash: hash,
        random: () => 0.5,
        findUser: async (e) => {
          seen.push(e)
          return e === registered
            ? { id: 'u1', email: e, name: null, image: null, role: 'member', password: hash, disabled: false }
            : null
        },
      },
    )
    expect(seen).toEqual([registered])
    expect(r).not.toBeNull()
  })
})
