// Reviewer attack cases, round 5. The round-4 fix applies the panel CSP to /auth/* and /api/auth/* on a
// Studio host whatever the Cookie header looks like. These cases pin that for every sign-in page and
// route that exists (including the reset-password form, which has a password field), for deeper and
// bare paths, and check that the rule does not spill onto Studio's own pages.
import { readdirSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, relative, sep } from 'node:path'
import { NextRequest } from 'next/server'
import { describe, expect, it } from 'vitest'
import { middleware } from '../src/middleware'
import { SESSION_COOKIE_NAME } from '../src/lib/session-cookie'

const require = createRequire(import.meta.url)
const root = join(__dirname, '..')
const STUDIO = '/gateway/studio/demo'
const N = SESSION_COOKIE_NAME

type Rule = { source: string; has?: unknown[]; missing?: unknown[]; headers: { key: string; value: string }[] }

async function configCsp(pathname: string, reqHeaders: Record<string, string>) {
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
  let csp: string | undefined
  for (const rule of rules) {
    const match = getPathMatch(rule.source, {
      strict: true,
      removeUnnamedParams: true,
      regexModifier: (re: string) => modifyRouteRegex(re),
      sensitive: !!cfg.experimental?.caseSensitiveRoutes,
    })
    if (!match(pathname)) continue
    if ((rule.has || rule.missing) && !matchHas({ headers: reqHeaders }, {}, rule.has, rule.missing)) continue
    for (const h of rule.headers) if (h.key.toLowerCase() === 'content-security-policy') csp = h.value
  }
  return csp
}

async function studioHost(pathname: string, cookie: string) {
  const reqHeaders: Record<string, string> = { 'x-studio-gateway': STUDIO }
  if (cookie) reqHeaders.cookie = cookie
  const res = middleware(new NextRequest(`https://demo-studio.example.test${pathname}`, { headers: reqHeaders }))
  const rewritten = res.headers.get('x-middleware-rewrite') ?? ''
  const intoStudio = new URL(rewritten || 'https://x/').pathname.startsWith(STUDIO)
  const redirected = res.status >= 300 && res.status < 400
  return { intoStudio, redirected, csp: await configCsp(pathname, reqHeaders) }
}

// Every URL the app router serves under src/app/auth and src/app/api/auth, with dynamic segments
// filled in. Read from disk so a sign-in page added later is covered without editing this file.
function routesUnder(dir: string, file: RegExp): string[] {
  const out: string[] = []
  const walk = (d: string) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e)
      if (statSync(p).isDirectory()) walk(p)
      else if (file.test(e)) {
        const segs = relative(join(root, 'src/app'), d).split(sep)
        out.push('/' + segs.map((s) => (s.startsWith('[') ? 'x-dyn' : s)).join('/'))
      }
    }
  }
  walk(join(root, dir))
  return out.sort()
}
const signInPages = routesUnder('src/app/auth', /^page\.tsx$/)
const signInRoutes = routesUnder('src/app/api/auth', /^route\.ts$/)

const hostile: [string, string][] = [
  ['no cookie', ''],
  ['undecodable escape', `${N}=%`],
  ['truncated UTF-8 escape', `${N}=a%E0%A4%A`],
  ['real session plus a tossed empty duplicate', `${N}=real-session-value; ${N}=`],
  ['space before the equals sign', `${N} =real-session-value`],
  ['tossed empty duplicate first', `${N}=; ${N}=real-session-value`],
  ['quoted value', `${N}="real-session-value"`],
]

describe('round 5: every sign-in page and route on a Studio host keeps the panel CSP', () => {
  it('finds the sign-in pages and routes on disk (guards the enumeration itself)', () => {
    expect(signInPages).toEqual(expect.arrayContaining(['/auth/login', '/auth/register', '/auth/reset-password/x-dyn']))
    expect(signInRoutes).toEqual(expect.arrayContaining(['/api/auth/register', '/api/auth/x-dyn']))
  })

  for (const p of [...signInPages, ...signInRoutes]) {
    it.each(hostile)(`${p}: %s`, async (_l, cookie) => {
      const r = await studioHost(p, cookie)
      if (!r.intoStudio && !r.redirected) expect(r.csp, `${p} served by the panel without CSP`).toMatch(/frame-ancestors 'none'/)
    })
  }

  it.each(hostile)('deeper and bare sign-in paths: %s', async (_l, cookie) => {
    for (const p of ['/auth/reset-password/tok/extra', '/auth/login/a/b', '/api/auth', '/auth', '/api/auth/callback/credentials']) {
      const r = await studioHost(p, cookie)
      if (!r.intoStudio && !r.redirected) expect(r.csp, `${p} without CSP`).toMatch(/frame-ancestors 'none'/)
    }
  })
})

describe('round 5: the sign-in rule does not spill onto Studio', () => {
  it.each([
    '/project/default/auth/users',
    '/project/default/auth/providers',
    '/project/default',
    '/api/platform/projects',
  ])('a signed-in Studio page %s is rewritten into Studio and gets no panel CSP', async (p) => {
    const r = await studioHost(p, `${N}=real-session-value`)
    expect(r.intoStudio).toBe(true)
    expect(r.csp).toBeUndefined()
  })

  it('the panel-host Studio subtree, including a Studio auth path, gets no panel CSP', async () => {
    for (const p of [`${STUDIO}/auth/login`, `${STUDIO}/project/default/auth/users`]) {
      expect(await configCsp(p, {}), p).toBeUndefined()
      expect(await configCsp(p, { cookie: `${N}=real-session-value` }), p).toBeUndefined()
    }
  })
})
