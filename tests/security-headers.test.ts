import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { createRequire } from 'node:module'
import { describe, expect, it } from 'vitest'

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

  it("does not put the panel's CSP/framing rules on Studio, which the gateway proxies", async () => {
    const rs = await rules()
    for (const key of ['Content-Security-Policy', 'X-Frame-Options']) {
      const holders = rs.filter((r) => r.headers.some((h) => h.key === key))
      expect(holders.length).toBeGreaterThan(0)
      for (const r of holders) {
        const missing = JSON.stringify(r.missing ?? [])
        expect(missing, key).toMatch(/x-studio-gateway/i)
        expect(r.source, key).not.toMatch(/^\/gateway/)
      }
    }
    // And the path-based gateway entry is excluded as well.
    const cspRule = rs.find((r) => r.headers.some((h) => h.key === 'Content-Security-Policy'))!
    expect(cspRule.source).toMatch(/\?!gateway\/studio|gateway/)
  })
})
