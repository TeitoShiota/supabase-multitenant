import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'

/**
 * Reviewer attacks on the navigation pass: a fallback screen Next renders instead of a page
 * (`error`, `not-found`, `global-error`, `forbidden`, `unauthorized`) may sit in any route segment
 * and then replaces the root one for that subtree. Each of them must link back into the panel, or
 * a server error / 404 below that segment is a dead end again.
 */

const APP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/app')
const FALLBACK_FILE = /^(error|not-found|global-error|forbidden|unauthorized)\.(tsx|ts|jsx|js)$/

function walk(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) walk(full, found)
    else if (FALLBACK_FILE.test(entry)) found.push(full)
  }
  return found
}

/** Static hrefs of every JSX element in the file. */
function hrefs(file: string): string[] {
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const out: string[] = []
  const visit = (n: ts.Node) => {
    if (ts.isJsxAttribute(n) && n.name.getText() === 'href' && n.initializer) {
      const init = n.initializer
      if (ts.isStringLiteral(init)) out.push(init.text)
      else if (ts.isJsxExpression(init) && init.expression && ts.isStringLiteralLike(init.expression)) out.push(init.expression.text)
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return out
}

const fallbacks = walk(APP_DIR)

describe('navigation (review): every fallback screen links back, at any depth', () => {
  it('finds the root not-found and error screens', () => {
    const rel = fallbacks.map((f) => path.relative(APP_DIR, f))
    expect(rel).toContain('not-found.tsx')
    expect(rel).toContain('error.tsx')
  })

  for (const file of fallbacks) {
    const rel = path.relative(APP_DIR, file)
    it(`${rel} links to /organizations and /`, () => {
      const links = hrefs(file)
      expect(links, `links in ${rel}: ${JSON.stringify(links)}`).toContain('/organizations')
      expect(links, `links in ${rel}: ${JSON.stringify(links)}`).toContain('/')
    })
  }
})
