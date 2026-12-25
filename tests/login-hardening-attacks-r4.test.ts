// Reviewer attack cases, round 4. The CSP exemption for Studio responses (next.config.js) and the
// decision to rewrite into Studio (src/middleware.ts) both read the session cookie, but each with its
// own parser. Whenever the middleware serves the panel's own page on a Studio host, that page must
// carry the panel CSP, whatever the Cookie header looks like.
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { NextRequest } from 'next/server'
import { describe, expect, it } from 'vitest'
import { middleware } from '../src/middleware'
import { SESSION_COOKIE_NAME } from '../src/lib/session-cookie'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')
const STUDIO = '/gateway/studio/demo'

type Rule = { source: string; has?: unknown[]; missing?: unknown[]; headers: { key: string; value: string }[] }

async function configHeaders(pathname: string, reqHeaders: Record<string, string>) {
  const prev = process.env.NODE_ENV
  ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
  let cfg: { experimental?: { caseSensitiveRoutes?: boolean }; headers: () => Promise<unknown[]> }
  let rules: Rule[]
  try {
    delete require.cache[require.resolve(join(root, 'next.config.js'))]
    cfg = require(join(root, 'next.config.js'))
    rules = (await cfg.headers()) as Rule[]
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

/** What a browser gets for `pathname` on a Studio host: did middleware hand it to Studio, and the CSP
 * from wherever it comes (config rules or the middleware response). */
async function studioHost(pathname: string, cookie: string) {
  const reqHeaders = { 'x-studio-gateway': STUDIO, cookie }
  const res = middleware(new NextRequest(`https://demo-studio.example.test${pathname}`, { headers: reqHeaders }))
  const rewritten = res.headers.get('x-middleware-rewrite') ?? ''
  const intoStudio = new URL(rewritten || 'https://x/').pathname.startsWith(STUDIO)
  const redirected = res.status >= 300 && res.status < 400
  const csp =
    res.headers.get('content-security-policy') ?? (await configHeaders(pathname, reqHeaders))['content-security-policy']
  return { intoStudio, redirected, csp }
}

const N = SESSION_COOKIE_NAME
// Cookie headers a browser can end up sending. Any sibling host under the cookie's parent domain can
// set a cookie for it (cookie tossing), and a domain-scoped plus a host-only cookie of one name are
// both sent. A tossed `Domain=<parent>` cookie with a bad value is enough for these shapes.
const malformed: [string, string][] = [
  ['undecodable percent escape', `${N}=%`],
  ['invalid percent sequence', `${N}=%zz`],
  ['truncated UTF-8 escape', `${N}=a%E0%A4%A`],
  ['real session followed by a tossed empty duplicate', `${N}=real-session-value; ${N}=`],
  ['space before the equals sign', `${N} =real-session-value`],
]

describe('round 4: the CSP exemption agrees with the middleware about the session cookie', () => {
  for (const p of ['/auth/login', '/auth/register', '/auth/forgot-password', '/api/auth/csrf']) {
    it.each(malformed)(`${p} served by the panel on a Studio host keeps the CSP: %s`, async (_label, cookie) => {
      const r = await studioHost(p, cookie)
      if (!r.intoStudio && !r.redirected) expect(r.csp, 'panel page went out without CSP').toMatch(/frame-ancestors 'none'/)
    })
  }

  it('control: a well-formed session is rewritten into Studio and gets no panel CSP', async () => {
    const r = await studioHost('/project/default', `${N}=real-session-value`)
    expect(r.intoStudio).toBe(true)
    expect(r.csp).toBeUndefined()
  })

  it('control: no cookie at all serves the panel sign-in page with the CSP', async () => {
    const r = await studioHost('/auth/login', '')
    expect(r.intoStudio).toBe(false)
    expect(r.csp).toMatch(/frame-ancestors 'none'/)
  })
})
