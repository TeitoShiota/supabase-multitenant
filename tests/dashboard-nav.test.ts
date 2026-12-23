import * as React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const redirect = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT ${url}`)
})

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/dashboard',
  redirect: (url: string) => redirect(url),
}))

const getSessionUser = vi.fn()
vi.mock('@/lib/auth', () => ({ getSessionUser: () => getSessionUser() }))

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

const ada = { id: 'u1', email: 'ada@example.com', name: 'Ada Lovelace', role: 'member' }

async function renderPage() {
  const { default: DashboardPage } = await import('@/app/dashboard/page')
  return renderToStaticMarkup(await DashboardPage())
}

describe('/dashboard (All projects) is not a dead end', () => {
  beforeEach(() => {
    redirect.mockClear()
    getSessionUser.mockReset()
  })

  it('renders a crumb that links back to /organizations', async () => {
    getSessionUser.mockResolvedValue(ada)
    const html = await renderPage()
    expect(html).toMatch(/<a [^>]*href="\/organizations"[^>]*>Organizations<\/a>/)
    expect(html).toContain('All projects')
  })

  it('shows the signed-in user in the topbar, not the placeholder', async () => {
    getSessionUser.mockResolvedValue(ada)
    const html = await renderPage()
    expect(html).toMatch(/>AL<\/button>/)
  })

  it('sends a visitor without a session to the login page', async () => {
    getSessionUser.mockResolvedValue(null)
    await expect(renderPage()).rejects.toThrow('NEXT_REDIRECT /auth/login?next=/dashboard')
  })
})
