// Reviewer attack cases, round 3 (contract lens). Each case attacks one card requirement from a side
// the earlier rounds did not cover; all of them must hold.
import { createRequire } from 'node:module'
import { join } from 'node:path'
import bcrypt from 'bcryptjs'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { authorizeCredentials } from '@/lib/credentials-login'
import { LOGIN_LIMITS, clientIp, throttleKey } from '@/lib/login-throttle'
import { MAX_PASSWORD_BYTES, validateNewPassword } from '@/lib/password-policy'
import { createMemoryThrottleStore } from './helpers/memory-throttle-store'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')

const PASSWORD = 'correct horse battery'
let hash: string
let dummy: string
beforeAll(async () => {
  hash = await bcrypt.hash(PASSWORD, 4)
  dummy = await bcrypt.hash('unused-dummy', 4)
})

function setup(now: () => Date = () => new Date('2026-12-24T10:00:00Z')) {
  const mem = createMemoryThrottleStore()
  const compare = vi.fn((p: string, h: string) => bcrypt.compare(p, h))
  const findUser = vi.fn(async (email: string) =>
    email === 'owner@example.com'
      ? { id: 'u1', email, name: null, image: null, role: 'owner', password: hash, disabled: false }
      : null,
  )
  const deps = { store: mem.store, findUser, compare, now, dummyHash: dummy }
  const req = (xff: string) => ({ headers: new Headers({ 'x-forwarded-for': xff }) })
  return { deps, compare, findUser, req, mem }
}

async function outcome(p: Promise<unknown>): Promise<string> {
  try {
    return (await p) ? 'ok' : 'denied'
  } catch (e) {
    return (e as { code?: string }).code ?? 'error'
  }
}

describe('round 3: password policy agrees with what bcrypt really hashes', () => {
  // bcryptjs exposes its own "would this be truncated" test. Whatever the policy accepts must never
  // be truncated, or two different passwords share one hash without the user knowing.
  const accepted = [
    'a'.repeat(MAX_PASSWORD_BYTES),
    'a'.repeat(70) + 'æ',
    'a'.repeat(68) + '😀',
    'a'.repeat(69) + '\uD800', // lone surrogate: JSON.parse lets it through
    'a'.repeat(60) + '\uDC00\uDC00\uDC00\uDC00',
    'abcdefgh\u0000suffix',
  ]
  it.each(accepted)('accepted %j is never truncated by bcrypt', (pw) => {
    if (validateNewPassword(pw).ok) expect(bcrypt.truncates(pw)).toBe(false)
  })

  it.each(['a'.repeat(73), 'a'.repeat(71) + 'æ', 'a'.repeat(69) + '😀', 'a'.repeat(70) + '\uD800'])(
    'every password bcrypt would truncate is refused (%#)',
    (pw) => {
      expect(bcrypt.truncates(pw)).toBe(true)
      expect(validateNewPassword(pw).ok).toBe(false)
    },
  )

  it('a NUL byte does not end the password (bcryptjs hashes past it)', async () => {
    const pw = 'abcdefgh\u0000secret'
    const h = await bcrypt.hash(pw, 4)
    expect(await bcrypt.compare('abcdefgh', h)).toBe(false)
    expect(await bcrypt.compare('abcdefgh\u0000other!', h)).toBe(false)
  })
})

describe('round 3: per-IP bucket cannot be dodged by rewriting one address', () => {
  it.each([
    ['203.0.113.7', ['::ffff:203.0.113.7', '::FFFF:203.0.113.7', '0:0:0:0:0:ffff:203.0.113.7', '::ffff:cb00:7107', ' 203.0.113.7 ']],
    ['2001:db8:1:2::1', ['2001:db8:1:2:ffff:ffff:ffff:ffff', '2001:DB8:1:2::abcd', '2001:0db8:0001:0002::9', 'fe80::1%eth0'.replace('fe80::1', '2001:db8:1:2::7')]],
  ])('spellings of %s share one bucket', (base, variants) => {
    const want = clientIp(new Headers({ 'x-forwarded-for': base }), 1)
    expect(want).not.toBeNull()
    for (const v of variants) expect(clientIp(new Headers({ 'x-forwarded-for': v }), 1)).toBe(want)
  })

  it('21 attempts spread over spellings of one IPv4 address hit the per-IP lock', async () => {
    const { deps, req } = setup()
    const spellings = ['203.0.113.7', '::ffff:203.0.113.7', '::FFFF:cb00:7107', '0:0:0:0:0:ffff:203.0.113.7']
    const results: string[] = []
    for (let i = 0; i <= LOGIN_LIMITS.ip; i++) {
      results.push(
        await outcome(
          authorizeCredentials({ email: `spray${i}@example.com`, password: 'bad' }, req(spellings[i % spellings.length]), deps),
        ),
      )
    }
    expect(results.slice(0, LOGIN_LIMITS.ip).every((r) => r === 'denied')).toBe(true)
    expect(results[LOGIN_LIMITS.ip]).toBe('too_many_attempts')
  })

  it('an address with a port or brackets is not a fresh bucket per port', () => {
    // Proxies differ on whether they append "ip:port" or "[v6]:port". Either it is normalised to the
    // address, or it is ignored (no IP, email limit only). It must never become a per-port key.
    const a = clientIp(new Headers({ 'x-forwarded-for': '203.0.113.7:1111' }), 1)
    const b = clientIp(new Headers({ 'x-forwarded-for': '203.0.113.7:2222' }), 1)
    if (a !== null || b !== null) expect(a).toBe(b)
    const c = clientIp(new Headers({ 'x-forwarded-for': '[2001:db8::1]:1111' }), 1)
    const d = clientIp(new Headers({ 'x-forwarded-for': '[2001:db8::1]:2222' }), 1)
    if (c !== null || d !== null) expect(c).toBe(d)
  })
})

describe('round 3: lock window boundaries', () => {
  it('the lock lasts the full 15 minutes after the 6th attempt and not a second longer', async () => {
    let t = new Date('2026-12-24T10:00:00Z').getTime()
    const { deps, req } = setup(() => new Date(t))
    const ip = '198.51.100.40'
    for (let i = 0; i < LOGIN_LIMITS.email; i++) {
      expect(await outcome(authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(ip), deps))).toBe('denied')
    }
    t += 1000
    const lockStart = t
    expect(await outcome(authorizeCredentials({ email: 'owner@example.com', password: 'bad' }, req(ip), deps))).toBe(
      'too_many_attempts',
    )
    t = lockStart + LOGIN_LIMITS.lockMs - 1
    expect(await outcome(authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req(ip), deps))).toBe(
      'too_many_attempts',
    )
    t = lockStart + LOGIN_LIMITS.lockMs + 1
    expect(await outcome(authorizeCredentials({ email: 'owner@example.com', password: PASSWORD }, req(ip), deps))).toBe('ok')
  })

  it('slow guessing (one every 3 minutes) still locks: the window does not slide past old failures', async () => {
    let t = new Date('2026-12-24T10:00:00Z').getTime()
    const { deps, req, compare } = setup(() => new Date(t))
    const results: string[] = []
    for (let i = 0; i < 6; i++) {
      results.push(await outcome(authorizeCredentials({ email: 'owner@example.com', password: `g${i}` }, req('198.51.100.41'), deps)))
      t += 2 * 60_000 + 59_000
    }
    expect(results).toEqual(['denied', 'denied', 'denied', 'denied', 'denied', 'too_many_attempts'])
    expect(compare).toHaveBeenCalledTimes(5)
  })
})

describe('round 3: throttle keys', () => {
  it('email and ip keys never collide, even for an identifier that looks like the other kind', () => {
    expect(throttleKey('email', '203.0.113.7')).not.toBe(throttleKey('ip', '203.0.113.7'))
    expect(throttleKey('email', 'ip:203.0.113.7')).not.toBe(throttleKey('ip', '203.0.113.7'))
  })

  it('the key contains no part of the address in clear text', () => {
    const k = throttleKey('email', 'owner@example.com')
    expect(k).not.toMatch(/owner|example/)
    expect(k).toMatch(/^email:[0-9a-f]{64}$/)
  })
})

/** Headers Next adds for this request, through Next's own matcher (same as the round-2 helper). */
async function nextHeaders(pathname: string, reqHeaders: Record<string, string> = {}) {
  const prev = process.env.NODE_ENV
  ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
  let cfg: { experimental?: { caseSensitiveRoutes?: boolean }; headers: () => Promise<unknown[]> }
  let rules: { source: string; has?: unknown[]; missing?: unknown[]; headers: { key: string; value: string }[] }[]
  try {
    delete require.cache[require.resolve(join(root, 'next.config.js'))]
    cfg = require(join(root, 'next.config.js'))
    rules = (await cfg.headers()) as typeof rules
  } finally {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = prev
  }
  const { getPathMatch } = require('next/dist/shared/lib/router/utils/path-match')
  const { matchHas } = require('next/dist/shared/lib/router/utils/prepare-destination')
  const { modifyRouteRegex } = require('next/dist/lib/redirect-status')
  const out: Record<string, string> = {}
  for (const rule of rules) {
    const match = getPathMatch(rule.source, {
      strict: true,
      removeUnnamedParams: true,
      regexModifier: (re: string) => modifyRouteRegex(re),
      sensitive: !!cfg.experimental?.caseSensitiveRoutes,
    })
    if (!match(pathname)) continue
    if ((rule.has || rule.missing) && !matchHas({ headers: reqHeaders }, {}, rule.has, rule.missing)) continue
    for (const h of rule.headers) out[h.key.toLowerCase()] = h.value
  }
  return out
}

describe('round 3: the panel sign-in form on a Studio host keeps the panel CSP', () => {
  // On <slug>-studio.<domain> the proxy adds x-studio-gateway to EVERY request. middleware.ts only
  // rewrites into Studio when the session cookie is present; a signed-out visitor is served the
  // panel's own /auth/* pages and /api/auth/*. That is the panel's credential form, so it needs the
  // panel CSP as much as the panel host does. Studio's own responses (cookie present) stay excluded.
  const studio = { 'x-studio-gateway': '/gateway/studio/demo' }
  it.each(['/auth/login', '/auth/register', '/auth/forgot-password', '/api/auth/csrf'])(
    'signed out on the Studio host: %s carries the panel CSP',
    async (p) => {
      const h = await nextHeaders(p, studio)
      expect(h['content-security-policy']).toMatch(/frame-ancestors 'none'/)
    },
  )

  it('signed in on the Studio host (rewritten into Studio): no panel CSP, still DENY', async () => {
    const h = await nextHeaders('/project/default', { ...studio, cookie: 'smbt-session=abc' })
    expect(h['content-security-policy']).toBeUndefined()
    expect(h['x-frame-options']).toBe('DENY')
  })
})

describe('round 3: CSP is complete enough to matter', () => {
  it('the production CSP blocks plugins, base hijacking, foreign form posts and framing', async () => {
    const prev = process.env.NODE_ENV
    ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
    try {
      delete require.cache[require.resolve(join(root, 'next.config.js'))]
      const rules = (await require(join(root, 'next.config.js')).headers()) as {
        headers: { key: string; value: string }[]
      }[]
      const csp = rules.flatMap((r) => r.headers).find((h) => h.key === 'Content-Security-Policy')?.value ?? ''
      const dir = Object.fromEntries(
        csp.split(';').map((d) => d.trim().split(/\s+/)).map(([k, ...v]) => [k, v]),
      ) as Record<string, string[]>
      expect(dir['object-src']).toEqual(["'none'"])
      expect(dir['base-uri']).toEqual(["'self'"])
      expect(dir['form-action']).toEqual(["'self'"])
      expect(dir['frame-ancestors']).toEqual(["'none'"])
      expect(dir['script-src']).not.toContain("'unsafe-eval'")
      for (const [k, v] of Object.entries(dir)) {
        if (k === 'img-src') continue // https: images are intended (avatars)
        expect(v, k).not.toContain('*')
        expect(v, k).not.toContain('http:')
        expect(v, k).not.toContain('https:')
      }
    } finally {
      ;(process.env as Record<string, string | undefined>).NODE_ENV = prev
    }
  })
})
