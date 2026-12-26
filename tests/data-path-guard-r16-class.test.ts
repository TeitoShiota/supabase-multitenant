import { describe, expect, it } from 'vitest'
import { isAtOrBelow } from '@/lib/data-path-guard'
import { planBindChecks } from '@/lib/compose-binds'

/**
 * Class: deciding "is p at or below root" with a string test (`path.relative` + startsWith('..')).
 * Every at/below decision goes through isAtOrBelow; one cell per name shape.
 */
describe('isAtOrBelow: one owner for every at/below decision', () => {
  const root = '/srv/data'
  const cells: Array<[string, string, string, boolean]> = [
    ['child named ..x', '/srv/data/..x', root, true],
    ['child named ..tmp below a deeper dir', '/srv/data/a/..tmp', root, true],
    ['child named ... (three dots)', '/srv/data/...', root, true],
    ['child named .x', '/srv/data/.x', root, true],
    ['child named x..', '/srv/data/x..', root, true],
    ['child named .. (a real parent segment) climbs out', '/srv/data/..', root, false],
    ['.. in the middle resolves first', '/srv/data/a/../../other', root, false],
    ['.. in the middle that stays inside', '/srv/data/a/../b', root, true],
    ['trailing slash on the child', '/srv/data/a/', root, true],
    ['trailing slash on the root', '/srv/data/a', `${root}/`, true],
    ['double slashes', '/srv//data//a', root, true],
    ['/. segments', '/srv/data/./a', root, true],
    ['the root itself', root, root, true],
    ['prefix-sharing sibling data..x', '/srv/data..x', root, false],
    ['prefix-sharing sibling data2', '/srv/data2', root, false],
    ['parent of the root', '/srv', root, false],
    ['root / contains everything', '/srv/data', '/', true],
    ['root / contains /', '/', '/', true],
    ['/ is not below a deeper root', '/', root, false],
  ]
  it.each(cells)('%s', (_name, child, dir, expected) => {
    expect(isAtOrBelow(child, dir)).toBe(expected)
  })
})

describe('planBindChecks scope and own mounts use the same containment', () => {
  const roots = ['/srv/data']
  it('a source DATA_PATH/..shared is in scope', () => {
    // not an absolute path under a real directory: only the scope decision matters here
    const plan = planBindChecks(['/srv/data/..shared'], roots, [])
    expect(plan.dirs.length + plan.refusals.length).toBeGreaterThan(0)
  })
  it('a source in a prefix-sharing sibling stays the operator host path', () => {
    const plan = planBindChecks(['/srv/data..x'], roots, [])
    expect(plan).toEqual({ dirs: [], refusals: [] })
  })
  it('a source reaching out with .. is outside', () => {
    const plan = planBindChecks(['/srv/data/../other'], roots, [])
    expect(plan).toEqual({ dirs: [], refusals: [] })
  })
})
