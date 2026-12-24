import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { createRequire } from 'node:module'
import { describe, expect, it } from 'vitest'
import { SESSION_COOKIE_NAME } from '../src/lib/session-cookie'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')

type Rule = { source: string; has?: unknown[]; missing?: unknown[]; headers: { key: string; value: string }[] }

async function rules(env: string = 'production'): Promise<Rule[]> {
  const prev = process.env.NODE_ENV
  ;(process.env as Record<string, string | undefined>).NODE_ENV = env
  try {
    delete require.cache[require.resolve('../next.config.js')]
    return await require('../next.config.js').headers()
  } finally {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = prev
  }
}
const valueOf = (rs: Rule[], key: string) =>
  rs.flatMap((r) => r.headers).filter((h) => h.key.toLowerCase() === key.toLowerCase())
const csp = async (env?: string) => {
  const rs = await rules(env)
  const v = valueOf(rs, 'Content-Security-Policy')[0]?.value ?? ''
  return Object.fromEntries(v.split(';').map((d) => d.trim()).filter(Boolean).map((d) => {
    const [name, ...vals] = d.split(/\s+/)
    return [name, vals]
  })) as Record<string, string[]>
}

describe('security headers (next.config.js)', () => {
  it('sends nosniff, a referrer policy and HSTS on every path', async () => {
    const rs = await rules()
    const all = rs.filter((r) => r.source === '/:path*' && !r.has && !r.missing)
    const h = Object.fromEntries(all.flatMap((r) => r.headers).map((x) => [x.key.toLowerCase(), x.value]))
    expect(h['x-content-type-options']).toBe('nosniff')
    expect(h['referrer-policy']).toBe('strict-origin-when-cross-origin')
    expect(h['strict-transport-security']).toMatch(/^max-age=\d{8,}/)
    expect(Number(/max-age=(\d+)/.exec(h['strict-transport-security'])![1])).toBeGreaterThanOrEqual(31536000)
  })

  it('denies framing (X-Frame-Options DENY and frame-ancestors none)', async () => {
    expect(valueOf(await rules(), 'X-Frame-Options')[0].value).toBe('DENY')
    expect((await csp())['frame-ancestors']).toEqual(["'none'"])
  })

  it('the panel never frames anything, so DENY has no exception to carve out', () => {
    const hits: string[] = []
    const walk = (d: string) => {
      for (const f of readdirSync(d)) {
        const p = join(d, f)
        if (statSync(p).isDirectory()) walk(p)
        else if (/\.(tsx?|jsx?)$/.test(f) && /<iframe\b|<frame\b|<embed\b/i.test(readFileSync(p, 'utf8'))) hits.push(p)
      }
    }
    walk(join(root, 'src'))
    expect(hits).toEqual([])
  })

  it('has a CSP that locks down the dangerous directives', async () => {
    const c = await csp()
    expect(c['default-src']).toEqual(["'self'"])
    expect(c['object-src']).toEqual(["'none'"])
    expect(c['base-uri']).toEqual(["'self'"])
    expect(c['form-action']).toEqual(["'self'"])
    expect(c['connect-src']).toEqual(["'self'"])
    expect(c['frame-src'] ?? c['default-src']).not.toContain('*')
    for (const [name, vals] of Object.entries(c)) {
      expect(vals, name).not.toContain('*')
      if (name !== 'img-src') expect(vals, name).not.toContain('https:')
    }
  })

  it("lets Next hydrate: inline scripts allowed (no nonce plumbing), eval only in dev", async () => {
    const prod = await csp('production')
    expect(prod['script-src']).toContain("'self'")
    expect(prod['script-src']).toContain("'unsafe-inline'")
    expect(prod['script-src']).not.toContain("'unsafe-eval'")
    expect((await csp('development'))['script-src']).toContain("'unsafe-eval'")
  })

  it('serves what the app actually loads: own fonts and styles, data/https images', async () => {
    const c = await csp()
    expect(c['font-src']).toEqual(["'self'", 'data:'])
    expect(c['style-src']).toContain("'unsafe-inline'")
    expect(c['img-src']).toEqual(expect.arrayContaining(["'self'", 'data:', 'https:']))
  })

  // Which paths the rules really match (including /gateway/studiox) is asserted against Next's own
  // route matcher in login-hardening-attacks.test.ts.
  it("keeps the panel's CSP off Studio, which the gateway proxies and which ships its own", async () => {
    const holders = (await rules()).filter((r) => r.headers.some((h) => h.key === 'Content-Security-Policy'))
    expect(holders.length).toBeGreaterThan(0)
    // Every CSP rule is either off for x-studio-gateway requests, or only on for those that carry no
    // session (middleware.ts rewrites only requests with the session cookie into Studio), or only on
    // for the panel's own sign-in routes, which a malformed cookie can make the middleware serve on a
    // Studio host while Next's cookie parser still reports a session.
    for (const r of holders) {
      const off = /x-studio-gateway/i.test(JSON.stringify(r.missing ?? []))
      const signedOutOnly =
        /x-studio-gateway/i.test(JSON.stringify(r.has ?? [])) &&
        JSON.stringify(r.missing ?? []).includes(SESSION_COOKIE_NAME)
      const signInRoutesOnly =
        /x-studio-gateway/i.test(JSON.stringify(r.has ?? [])) && r.source === '/(auth|api/auth)/:path*'
      expect(off || signedOutOnly || signInRoutesOnly, JSON.stringify(r)).toBe(true)
    }
  })

  it('pins the cookie name in next.config.js to the one the middleware reads', () => {
    expect(readFileSync(join(root, 'next.config.js'), 'utf8')).toContain(
      `const SESSION_COOKIE_NAME = '${SESSION_COOKIE_NAME}'`,
    )
  })

  it('denies framing on every path, the Studio host included (no has/missing condition)', async () => {
    const holders = (await rules()).filter((r) => r.headers.some((h) => h.key === 'X-Frame-Options'))
    expect(holders.length).toBeGreaterThan(0)
    for (const r of holders) {
      expect(r.source).toBe('/:path*')
      expect(r.has ?? []).toEqual([])
      expect(r.missing ?? []).toEqual([])
    }
  })
})
