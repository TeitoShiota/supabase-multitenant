import * as React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/dashboard',
}))

// Server rendering never runs effects, so the page would stay on its initial
// "Loading..." state. Start every `useState(true)` as false to render the loaded page.
vi.mock('react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react')>()
  return {
    ...actual,
    useState: (initial: unknown) => actual.useState(initial === true ? false : initial),
  }
})

// vitest transpiles JSX with the classic runtime here, so make `React` visible to the page.
;(globalThis as { React?: unknown }).React = React

describe('/dashboard (All projects) is not a dead end', () => {
  it('renders a crumb that links back to /organizations', async () => {
    const { default: DashboardPage } = await import('@/app/dashboard/page')
    const html = renderToStaticMarkup(React.createElement(DashboardPage))
    expect(html).toMatch(/<a [^>]*href="\/organizations"[^>]*>Organizations<\/a>/)
    expect(html).toContain('All projects')
  })
})
