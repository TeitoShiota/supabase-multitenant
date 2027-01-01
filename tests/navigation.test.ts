import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'

/**
 * Navigation pass: no page of the panel is a dead end.
 *
 * The test walks every `page.tsx` under src/app (so a page added later is caught too), and for each
 * route checks that a person can get back:
 *
 *  - `topbar` pages render the shared AppTopbar and at least one of its crumbs is a link to a page
 *    that exists;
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

function walkPages(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) walkPages(full, found)
    else if (entry === 'page.tsx') found.push(full)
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
    for (const candidate of [`${spec}.tsx`, `${spec}/index.tsx`]) {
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
function pointsAtPage(href: string): boolean {
  const pathOnly = href.split(/[?#]/)[0]
  return routes.some((route) => {
    const pattern = route
      .split('/')
      .map((seg) => (seg.startsWith('[') ? '[^/]+' : seg.replace(/[.*+?^${}()|\\]/g, '\\$&')))
      .join('/')
    return new RegExp(`^${pattern}$`).test(pathOnly)
  })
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

describe('navigation: a missing page is not a dead end either', () => {
  it('has a not-found page that links back into the panel', () => {
    const file = path.join(APP_DIR, 'not-found.tsx')
    expect(existsSync(file), 'src/app/not-found.tsx').toBe(true)
    const links = allHrefs([file]).filter((h): h is string => h !== null)
    expect(links).toContain('/organizations')
    expect(links).toContain('/')
    expect(links.every((h) => pointsAtPage(h))).toBe(true)
  })
})
