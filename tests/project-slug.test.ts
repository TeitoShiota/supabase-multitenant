import { describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/db', () => ({ prisma: {} }))

import { namespaceContainerNames } from '@/lib/compose'
import { projectSlug, slugifyProjectName } from '@/lib/project'

// What namespaceContainerNames and a docker compose project name accept.
const ACCEPTED = /^[a-z0-9][a-z0-9_-]*$/
const TS = 1798000000000

describe('slugifyProjectName', () => {
  it.each([
    ['Ørestad', 'oerestad'],
    ['Æblehaven', 'aeblehaven'],
    ['Åbyhøj', 'aabyhoej'],
    ['ÆØÅ', 'aeoeaa'],
    ['Café Crème', 'cafe-creme'],
    // Decomposed input (A + combining ring above) is the same word as the precomposed one.
    ['A\u030Abyh\u00F8j', 'aabyhoej'],
  ])('transliterates %s to %s', (name, base) => {
    expect(slugifyProjectName(name)).toBe(base)
  })

  it("keeps today's slug base for an ASCII name (control)", () => {
    expect(slugifyProjectName('acme')).toBe('acme')
    expect(slugifyProjectName('Acme Corp')).toBe('acme-corp')
    expect(slugifyProjectName('shop2')).toBe('shop2')
  })

  it('never starts or ends with a dash, and collapses runs of them', () => {
    expect(slugifyProjectName('../x')).toBe('x')
    expect(slugifyProjectName('  a   b  ')).toBe('a-b')
    expect(slugifyProjectName('a---b')).toBe('a-b')
  })

  it.each([[''], ['---'], ['   '], ['😀'], ['😀😀🎉'], ['../'], ['日本語']])(
    'falls back to "project" when nothing is left (%j)',
    (name) => {
      expect(slugifyProjectName(name)).toBe('project')
    },
  )

  it('caps a 5000-character name', () => {
    expect(slugifyProjectName('a'.repeat(5000))).toBe('a'.repeat(40))
    // A cut that lands on a dash must not leave a trailing one.
    expect(slugifyProjectName(`${'a'.repeat(39)} ${'b'.repeat(5000)}`)).toBe('a'.repeat(39))
    expect(slugifyProjectName('ø'.repeat(5000))).toMatch(ACCEPTED)
  })
})

describe('projectSlug', () => {
  it('keeps the slug of "acme" as today: <name>-<timestamp>', () => {
    expect(projectSlug('acme', TS)).toBe(`acme-${TS}`)
  })

  it.each([
    'Ørestad',
    'Æblehaven',
    'Åbyhøj',
    '../x',
    '---',
    '',
    '😀',
    'x'.repeat(5000),
    '-leading',
    'Ørestad '.repeat(1000),
  ])('makes a slug compose accepts from %j', (name) => {
    const slug = projectSlug(name, TS)
    expect(slug).toMatch(ACCEPTED)
    expect(slug.endsWith(`-${TS}`)).toBe(true)
    // `<slug>-studio` is used as a DNS label (63 characters at most).
    expect(`${slug}-studio`.length).toBeLessThanOrEqual(63)
    expect(() =>
      namespaceContainerNames('services:\n  db:\n    container_name: supabase-db\n', slug),
    ).not.toThrow()
  })

  it('maps the names of the report to readable slugs', () => {
    expect(projectSlug('Ørestad', TS)).toBe(`oerestad-${TS}`)
    expect(projectSlug('../x', TS)).toBe(`x-${TS}`)
    expect(projectSlug('---', TS)).toBe(`project-${TS}`)
    expect(projectSlug('', TS)).toBe(`project-${TS}`)
  })
})
