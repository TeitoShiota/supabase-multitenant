import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'

/**
 * Navigation pass: no page of the panel is a dead end.
 *
 * The test walks every page file (`page.{tsx,ts,jsx,js}`) under src/app (so a page added later is
 * caught too), and for each route checks that a person can get back:
 *
 *  - `topbar` pages render the shared AppTopbar; every linked crumb is a page that exists and the
 *    crumb just before the current one (the last) is the page's real parent, see PARENT below;
 *  - `brand` pages render the AppTopbar with a single crumb: /organizations is the top level every
 *    other page leads back to, and an invitation may be opened by someone with no session. Their way
 *    out is the brand link the AppTopbar always renders;
 *  - `public` pages (no session, no topbar) link to another page of the panel;
 *  - `landing` (/) is the site root and renders the SiteHeader.
 *
 * Every route must be classified below. An unclassified page fails the test on purpose: whoever adds
 * a page has to decide how the user gets back from it.
 */

const APP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/app')

type Kind = 'topbar' | 'brand' | 'public' | 'landing'

const ROUTES: Record<string, Kind> = {
  '/': 'landing',
  '/account': 'topbar',
  '/admin': 'topbar',
  '/auth/forgot-password': 'public',
  '/auth/login': 'public',
  '/auth/register': 'public',
  '/auth/reset-password/[token]': 'public',
  '/dashboard': 'topbar',
  '/dashboard/create-project': 'topbar',
  '/dashboard/projects/[id]/configure': 'topbar',
  '/dashboard/settings': 'topbar',
  '/docs': 'public',
  '/invite/[token]': 'brand',
  '/org/[orgId]': 'topbar',
  '/org/[orgId]/audit': 'topbar',
  '/org/[orgId]/settings': 'topbar',
  '/org/[orgId]/team': 'topbar',
  '/org/[orgId]/usage': 'topbar',
  '/organizations': 'brand',
  '/project/[id]': 'topbar',
}

/**
 * The linked crumbs of each page, outermost first: the last one is the page's real parent. Listed by
 * hand on purpose: "some crumb links somewhere" passes when the org crumb is deleted, because
 * Organizations is always there.
 */
const TRAIL: Record<string, string[]> = {
  '/account': ['/organizations'],
  '/admin': ['/organizations'],
  '/dashboard': ['/organizations'],
  '/dashboard/create-project': ['/organizations', '/dashboard'],
  '/dashboard/projects/[id]/configure': ['/organizations', '/org/[orgId]', '/project/[id]'],
  '/dashboard/settings': ['/organizations'],
  '/org/[orgId]': ['/organizations'],
  '/org/[orgId]/audit': ['/organizations', '/org/[orgId]'],
  '/org/[orgId]/settings': ['/organizations', '/org/[orgId]'],
  '/org/[orgId]/team': ['/organizations', '/org/[orgId]'],
  '/org/[orgId]/usage': ['/organizations', '/org/[orgId]'],
  // A project belongs to its organization (the crumb is left out only for a personal project).
  '/project/[id]': ['/organizations', '/org/[orgId]'],
}

/** Every file name Next serves as a page (default pageExtensions). */
const PAGE_FILE = /^page\.(tsx|ts|jsx|js)$/

function walkPages(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) walkPages(full, found)
    else if (PAGE_FILE.test(entry)) found.push(full)
  }
  return found
}

function routeOf(pageFile: string): string {
  const rel = path.relative(APP_DIR, path.dirname(pageFile)).split(path.sep).join('/')
  return rel === '' ? '/' : `/${rel}`
}

const pageFiles = walkPages(APP_DIR)
const routes = pageFiles.map(routeOf).sort()

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
}

/** The page file plus the sibling components it imports with a relative path (`./x-client`). */
function filesOf(pageFile: string): string[] {
  const files = [pageFile]
  const sf = parse(pageFile)
  sf.forEachChild((node) => {
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return
    const spec = node.moduleSpecifier.text
    if (!spec.startsWith('./')) return
    for (const candidate of ['tsx', 'ts', 'jsx', 'js'].flatMap((ext) => [`${spec}.${ext}`, `${spec}/index.${ext}`])) {
      const full = path.join(path.dirname(pageFile), candidate)
      if (existsSync(full)) files.push(full)
    }
  })
  return files
}

/** A static href, or a template with each `${...}` replaced by `X`. null = cannot be read statically. */
function hrefText(expr: ts.Expression): string | null {
  if (ts.isStringLiteralLike(expr)) return expr.text
  if (ts.isTemplateExpression(expr)) {
    return expr.head.text + expr.templateSpans.map((s) => `X${s.literal.text}`).join('')
  }
  return null
}

function descendants(node: ts.Node, visit: (n: ts.Node) => void) {
  visit(node)
  node.forEachChild((child) => descendants(child, visit))
}

function jsxAttribute(node: ts.JsxOpeningLikeElement, name: string): ts.JsxAttribute | undefined {
  return node.attributes.properties.find(
    (p): p is ts.JsxAttribute => ts.isJsxAttribute(p) && p.name.getText() === name,
  )
}

/** hrefs of every link-like JSX element and every `href` property in the files. */
function allHrefs(files: string[]): (string | null)[] {
  const out: (string | null)[] = []
  for (const file of files) {
    descendants(parse(file), (n) => {
      if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
        const attr = jsxAttribute(n, 'href')
        const init = attr?.initializer
        if (init && ts.isStringLiteral(init)) out.push(init.text)
        else if (init && ts.isJsxExpression(init) && init.expression) out.push(hrefText(init.expression))
      }
    })
  }
  return out
}

type Crumb = { hasLabel: boolean; href: string | null | undefined }

/** Crumbs of every AppTopbar in the files. `undefined` href = a crumb without a link. */
function topbarCrumbs(files: string[]): Crumb[][] {
  const bars: Crumb[][] = []
  for (const file of files) {
    const sf = parse(file)
    const consts = new Map<string, ts.Expression>()
    descendants(sf, (n) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) consts.set(n.name.text, n.initializer)
    })
    descendants(sf, (n) => {
      if (!(ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n))) return
      if (n.tagName.getText() !== 'AppTopbar') return
      const attr = jsxAttribute(n, 'crumbs')
      const init = attr?.initializer
      if (!init || !ts.isJsxExpression(init) || !init.expression) {
        bars.push([])
        return
      }
      const root = ts.isIdentifier(init.expression) ? (consts.get(init.expression.text) ?? init.expression) : init.expression
      const crumbs: Crumb[] = []
      descendants(root, (c) => {
        if (!ts.isObjectLiteralExpression(c)) return
        const props = c.properties.filter(ts.isPropertyAssignment)
        const label = props.find((p) => p.name.getText() === 'label')
        if (!label) return
        const href = props.find((p) => p.name.getText() === 'href')
        crumbs.push({ hasLabel: true, href: href ? hrefText(href.initializer) : undefined })
      })
      bars.push(crumbs)
    })
  }
  return bars
}

/** Does `href` (dynamic parts already replaced by X) name a page that exists? */
function matchesRoute(pathOnly: string, route: string): boolean {
  const pattern = route
    .split('/')
    .map((seg) => (seg.startsWith('[') ? '[^/]+' : seg.replace(/[.*+?^${}()|\\]/g, '\\$&')))
    .join('/')
  return new RegExp(`^${pattern}$`).test(pathOnly)
}

function pointsAtPage(href: string): boolean {
  const pathOnly = href.split(/[?#]/)[0]
  return routes.some((route) => matchesRoute(pathOnly, route))
}

/** The route pattern a crumb href points at (the most specific page when several match), or null. */
function routeOfHref(href: string): string | null {
  const pathOnly = href.split(/[?#]/)[0]
  const hits = routes.filter((route) => matchesRoute(pathOnly, route))
  hits.sort((a, b) => (a.match(/\[/g)?.length ?? 0) - (b.match(/\[/g)?.length ?? 0))
  return hits[0] ?? null
}

describe('navigation: the route list', () => {
  it('finds the panel pages', () => {
    expect(routes.length).toBeGreaterThanOrEqual(15)
  })

  it('classifies every page, and lists no page that is gone', () => {
    expect(routes).toEqual(Object.keys(ROUTES).sort())
  })
})

describe('navigation: every page has a way back', () => {
  for (const pageFile of pageFiles) {
    const route = routeOf(pageFile)
    const kind = ROUTES[route]
    if (!kind) continue // reported by the classification test above
    const files = filesOf(pageFile)

    if (kind === 'topbar') {
      it(`${route} renders AppTopbar with a crumb that links to a parent page`, () => {
        const bars = topbarCrumbs(files)
        expect(bars.length, 'no <AppTopbar crumbs={...}> found').toBeGreaterThan(0)
        for (const crumbs of bars) {
          const links = crumbs.filter((c) => c.href !== undefined)
          expect(links.length, 'no crumb links anywhere').toBeGreaterThan(0)
          // The linked crumbs are the route's real trail, so the one before the current page is its parent.
          expect(TRAIL[route], `TRAIL has no entry for ${route}`).toBeDefined()
          expect(
            links.map((c) => (c.href === null ? null : routeOfHref(c.href as string))),
            `crumb trail of ${route}`,
          ).toEqual(TRAIL[route])
          for (const link of links) {
            expect(link.href, 'crumb href must be a static path or template').not.toBeNull()
            expect(pointsAtPage(link.href as string), `crumb href ${link.href} is not a page`).toBe(true)
          }
          // The last crumb is the page itself: it must not link to itself as its only way back.
          expect(crumbs[crumbs.length - 1].href, 'the current page is the last crumb, without a link').toBeUndefined()
        }
      })
      it(`${route} has no page-local header next to the shared topbar`, () => {
        expect(/<header[\s>]/.test(readFileSync(pageFile, 'utf8')), 'page-local <header>: use AppTopbar crumbs').toBe(false)
      })
    }

    if (kind === 'landing') {
      it(`${route} renders the site header with the brand link`, () => {
        expect(readFileSync(pageFile, 'utf8').includes('<SiteHeader'), 'SiteHeader').toBe(true)
      })
    }

    if (kind === 'brand') {
      it(`${route} renders AppTopbar, whose brand link leads home`, () => {
        expect(topbarCrumbs(files).length).toBeGreaterThan(0)
        expect(/<Link href="\/"/.test(readFileSync(path.join(APP_DIR, '../components/app-topbar.tsx'), 'utf8')), 'brand link in AppTopbar').toBe(true)
      })
    }

    if (kind === 'public') {
      it(`${route} links to another page of the panel`, () => {
        const links = allHrefs(files).filter((h): h is string => h !== null && h.startsWith('/'))
        const others = links.filter((h) => pointsAtPage(h) && h.split(/[?#]/)[0] !== route)
        expect(others.length, `links found: ${JSON.stringify(links)}`).toBeGreaterThan(0)
      })
    }
  }
})

/** Links of a root-level fallback page (`not-found`, `error`): any page extension. */
function fallbackFile(name: string): string | undefined {
  return ['tsx', 'ts', 'jsx', 'js'].map((ext) => path.join(APP_DIR, `${name}.${ext}`)).find((f) => existsSync(f))
}

describe('navigation: a missing page or a failing page is not a dead end either', () => {
  for (const [name, what] of [
    ['not-found', 'a missing page'],
    ['error', 'a server error'],
    ['global-error', 'a failing root layout'],
  ] as const) {
    it(`has a ${name} page for ${what} that links back into the panel`, () => {
      const file = fallbackFile(name)
      expect(file, `src/app/${name}.tsx`).toBeDefined()
      const links = allHrefs([file as string]).filter((h): h is string => h !== null)
      expect(links).toContain('/organizations')
      expect(links).toContain('/')
      expect(links.every((h) => pointsAtPage(h))).toBe(true)
    })
  }

  it('the error page is a client component (Next requires it) and does not print the error', () => {
    const src = readFileSync(fallbackFile('error') as string, 'utf8')
    expect(/^['"]use client['"]/.test(src.trimStart()), "'use client' first").toBe(true)
    expect(/error\.(message|stack|digest)/.test(src), 'error.message/stack/digest must not be rendered').toBe(false)
  })
})
