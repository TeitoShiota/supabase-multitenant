import { describe, expect, it } from 'vitest'

import { isInsideDir, isStrictlyInsideDir } from '../src/lib/secret-file'

// Whole-segment containment: the one helper behind every "inside the project / projects root" check.
describe('isInsideDir / isStrictlyInsideDir compare whole path segments', () => {
  it.each([
    ['/a/b', '/a/b', true, false],
    ['/a/b', '/a/b/c', true, true],
    ['/a/b', '/a/b/..extra/c', true, true],
    ['/a/b', '/a/b/..extra', true, true],
    ['/a/b', '/a/bc', false, false],
    ['/a/b', '/a/b/../c', false, false],
    ['/a/b', '/a', false, false],
    ['/a/b', '/', false, false],
    ['/a/b', '/x/y', false, false],
    ['/a/b', '/a/..b', false, false],
  ])('root %s candidate %s -> inside %s, strictly %s', (root, candidate, inside, strict) => {
    expect(isInsideDir(root, candidate)).toBe(inside)
    expect(isStrictlyInsideDir(root, candidate)).toBe(strict)
  })
})
