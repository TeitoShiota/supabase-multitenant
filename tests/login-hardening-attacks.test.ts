// Reviewer attack cases for the login hardening (throttle, registration policy, security headers).
// Header cases run next.config.js's rules through Next's own route matcher, not a regex on the
// source string, so they test what Next will actually send.
import { createRequire } from 'node:module'
import { join } from 'node:path'
import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { authorizeCredentials } from '@/lib/credentials-login'
import { LOGIN_LIMITS, clientIp } from '@/lib/login-throttle'
import { MAX_PASSWORD_BYTES, validateNewPassword } from '@/lib/password-policy'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')

type HeaderRule = {
  source: string
  has?: { type: string; key: string; value?: string }[]
  missing?: { type: string; key: string; value?: string }[]
  headers: { key: string; value: string }[]
}

async function headerRules(): Promise<HeaderRule[]> {
  const prev = process.env.NODE_ENV
  ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
  try {
    delete require.cache[require.resolve(join(root, 'next.config.js'))]
    return await require(join(root, 'next.config.js')).headers()
  } finally {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = prev
  }
}

/** The response headers Next would add for this path and request headers (last rule wins per key). */
async function responseHeaders(pathname: string, reqHeaders: Record<string, string> = {}) {
  const { getPathMatch } = require('next/dist/shared/lib/router/utils/path-match')
  const { matchHas } = require('next/dist/shared/lib/router/utils/prepare-destination')
  const { modifyRouteRegex } = require('next/dist/lib/redirect-status')
  const req = { headers: Object.fromEntries(Object.entries(reqHeaders).map(([k, v]) => [k.toLowerCase(), v])) }
  const out: Record<string, string> = {}
  for (const rule of await headerRules()) {
    const match = getPathMatch(rule.source, {
      strict: true,
      removeUnnamedParams: true,
      regexModifier: (re: string) => modifyRouteRegex(re),
      sensitive: false,
    })
    if (!match(pathname)) continue
    if ((rule.has || rule.missing) && !matchHas(req, {}, rule.has, rule.missing)) continue
    for (const h of rule.headers) out[h.key.toLowerCase()] = h.value
  }
  return out
}

describe('security headers under attack (Next route matcher)', () => {
  it.each(['/', '/auth/login', '/auth/register', '/dashboard', '/organizations', '/api/auth/csrf', '/gatewayx', '/gateway/studiox/y'])(
    'panel path %s cannot be framed',
    async (path) => {
      const h = await responseHeaders(path)
      expect(h['x-frame-options']).toBe('DENY')
      expect(h['content-security-policy']).toMatch(/frame-ancestors 'none'/)
    },
  )

  // On a project's Studio host the proxy adds x-studio-gateway to every request, and the panel serves
  // its own login and register pages there to signed-out visitors (middleware.ts). Studio itself sends
  // X-Frame-Options DENY and frame-ancestors 'none', so nothing on that host needs to be framable.
  it.each(['/auth/login', '/auth/register', '/api/auth/csrf'])(
    'the panel page %s served on the Studio host still cannot be framed',
    async (path) => {
      const h = await responseHeaders(path, { 'x-studio-gateway': '/gateway/studio/demo' })
      expect(h['x-frame-options']).toBe('DENY')
    },
  )

  it('nosniff, referrer policy and HSTS also reach the Studio gateway paths', async () => {
    for (const [path, hdrs] of [
      ['/gateway/studio/demo/project/default', {}],
      ['/project/default', { 'x-studio-gateway': '/gateway/studio/demo' }],
    ] as const) {
      const h = await responseHeaders(path, hdrs)
      expect(h['x-content-type-options'], path).toBe('nosniff')
      expect(h['referrer-policy'], path).toBe('strict-origin-when-cross-origin')
      expect(h['strict-transport-security'], path).toMatch(/max-age=\d+/)
    }
  })
})

describe('login throttle under attack', () => {
  const PASSWORD = 'correct horse battery'
  let hash: string
  let dummy: string
  beforeAll(async () => {
    hash = await bcrypt.hash(PASSWORD, 4)
    dummy = await bcrypt.hash('x', 4)
  })
  const deps = () => {
    const mem = createMemoryThrottleStore()
    const compare = vi.fn((p: string, h: string) => bcrypt.compare(p, h))
    return {
      mem,
      compare,
      d: {
        store: mem.store,
        compare,
        dummyHash: dummy,
        now: () => new Date('2026-12-24T10:00:00Z'),
        random: () => 0.5,
        findUser: async (e: string) =>
          e === 'owner@example.com'
            ? { id: 'u1', email: e, name: null, image: null, role: 'owner', password: hash, disabled: false }
            : null,
      },
    }
  }

  it('case, whitespace and tab variants of one address share one counter', async () => {
    const { d, compare } = deps()
    const variants = ['owner@example.com', 'OWNER@example.com', ' owner@EXAMPLE.com', 'Owner@Example.Com\t', '\towner@example.com ']
    let blocked = 0
    for (let i = 0; i < 15; i++) {
      const email = variants[i % variants.length]
      await authorizeCredentials({ email, password: `guess-${i}` }, { headers: new Headers({ 'x-forwarded-for': `203.0.113.${i}` }) }, d).catch(() => {
        blocked++
      })
    }
    expect(compare).toHaveBeenCalledTimes(LOGIN_LIMITS.email)
    expect(blocked).toBe(10)
  })

  it('a huge or hostile X-Forwarded-For neither crashes nor turns into a counter key', async () => {
    const huge = Array.from({ length: 50_000 }, (_, i) => `10.${i % 256}.0.1`).join(',')
    const t = Date.now()
    expect(clientIp(new Headers({ 'x-forwarded-for': huge }))).toBe('10.79.0.1')
    expect(Date.now() - t).toBeLessThan(500)
    for (const bad of ["1.2.3.4' OR 1=1--", '999.1.1.1', 'unknown', '::ffff:999.1.1.1', ' , ']) {
      expect(clientIp(new Headers({ 'x-forwarded-for': bad })), bad).toBeNull()
    }
  })

  it('a correct password racing wrong guesses never gets more than 5 password checks into the window', async () => {
    const { d, compare } = deps()
    const req = { headers: new Headers({ 'x-forwarded-for': '198.51.100.9' }) }
    const tries = Array.from({ length: 30 }, (_, i) =>
      authorizeCredentials({ email: 'owner@example.com', password: i === 29 ? PASSWORD : `bad-${i}` }, req, d).catch(() => 'blocked'),
    )
    await Promise.all(tries)
    expect(compare.mock.calls.length).toBeLessThanOrEqual(LOGIN_LIMITS.email)
  })
})

// The control-plane database is not always UTC (a managed Postgres, or TZ set on the container). The
// throttle compares its stored times with the current time inside SQL, so the session time zone must
// not change the outcome. Runs only with TEST_DATABASE_URL (schema applied with `prisma db push`).
const dbUrl = process.env.TEST_DATABASE_URL
const dbDescribe = dbUrl ? describe : describe.skip
dbDescribe('login throttle on a real database in a non-UTC session time zone', () => {
  const withTz = (tz: string) => {
    const u = new URL(dbUrl!)
    u.searchParams.set('options', `-c timezone=${tz}`)
    return u.toString()
  }
  it.each(['America/Los_Angeles', 'Asia/Tokyo', 'Europe/Copenhagen'])('%s: blocks the 6th attempt and locks for exactly 15 minutes', async (tz) => {
    const { PrismaClient } = await import('@prisma/client')
    const lib = await import('@/lib/login-throttle')
    const db = new PrismaClient({ datasources: { db: { url: withTz(tz) } } })
    try {
      const store = lib.createPrismaThrottleStore(db)
      const now = new Date()
      const email = `tz-${tz}-${now.getTime()}-${Math.random()}@example.com`
      const results = []
      for (let i = 0; i < 6; i++) results.push(await lib.consumeAttempt(store, 'email', email, now))
      expect(results.map((r) => r.allowed)).toEqual([true, true, true, true, true, false])
      expect(results[5].retryAfterSeconds).toBe(LOGIN_LIMITS.lockMs / 1000)
      // Still locked one minute later, open again after the lock.
      expect((await lib.consumeAttempt(store, 'email', email, new Date(now.getTime() + 60_000))).allowed).toBe(false)
      expect((await lib.consumeAttempt(store, 'email', email, new Date(now.getTime() + LOGIN_LIMITS.lockMs + 1000))).allowed).toBe(true)
      await db.loginThrottle.delete({ where: { key: lib.throttleKey('email', email) } })
    } finally {
      await db.$disconnect()
    }
  })
})

describe('registration password policy agrees with bcrypt byte for byte', () => {
  const cases = [
    'a'.repeat(72),
    'a'.repeat(73),
    'æ'.repeat(36),
    'æ'.repeat(36) + 'a',
    '😀'.repeat(18),
    '😀'.repeat(18) + 'a',
    'a'.repeat(70) + '\uD800', // lone surrogate: UTF-8 encoders write 3 bytes
    'a'.repeat(69) + '\uD800',
    'e\u0301'.repeat(24), // combining accents: 3 bytes per pair
    'e\u0301'.repeat(24) + 'x',
    'abcdefg\u0000xyz', // NUL is a byte like any other
  ]
  it.each(cases.map((c) => [JSON.stringify(c).slice(0, 40), c]))('%s', (_label, pw) => {
    const accepted = validateNewPassword(pw).ok
    const tooLong = bcrypt.truncates(pw)
    if (tooLong) expect(accepted).toBe(false)
    if (!tooLong && pw.length >= 8 && pw.trim()) expect(accepted).toBe(true)
    expect(new TextEncoder().encode(pw).length > MAX_PASSWORD_BYTES).toBe(tooLong)
  })
})
