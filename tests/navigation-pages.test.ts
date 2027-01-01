import * as React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const redirect = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT ${url}`)
})
const notFound = vi.fn(() => {
  throw new Error('NEXT_NOT_FOUND')
})

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/',
  redirect: (url: string) => redirect(url),
  notFound: () => notFound(),
}))

const getSessionUser = vi.fn()
vi.mock('@/lib/auth', () => ({ getSessionUser: () => getSessionUser() }))

const projectFind = vi.fn()
const orgFind = vi.fn()
vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: (a: unknown) => projectFind(a) },
    organization: { findUnique: (a: unknown) => orgFind(a) },
  },
}))

const loadOrgAccess = vi.fn()
vi.mock('@/lib/access', () => ({ loadOrgAccess: (...a: unknown[]) => loadOrgAccess(...a) }))

// The client bodies fetch on mount and are not what is under test: render the pages' own markup.
vi.mock('@/app/dashboard/create-project/create-project-client', () => ({
  CreateProjectClient: () => React.createElement('div', { 'data-client': 'create-project' }),
}))
vi.mock('@/app/dashboard/settings/settings-client', () => ({
  SettingsClient: () => React.createElement('div', { 'data-client': 'settings' }),
}))
vi.mock('@/app/dashboard/projects/[id]/configure/configure-client', () => ({
  ConfigureProjectClient: () => React.createElement('div', { 'data-client': 'configure' }),
}))

// vitest transpiles JSX with the classic runtime here, so make `React` visible to the pages.
;(globalThis as { React?: unknown }).React = React

const ada = { id: 'u1', email: 'ada@example.com', name: 'Ada Lovelace', role: 'member' }
const link = (html: string, href: string, label: string) =>
  new RegExp(`<a [^>]*href="${href.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}"[^>]*>${label}</a>`).test(html)

describe('dashboard sub-pages have the shared topbar and a way back', () => {
  beforeEach(() => {
    for (const m of [redirect, notFound, getSessionUser, projectFind, orgFind, loadOrgAccess]) m.mockReset()
    redirect.mockImplementation((url: string) => {
      throw new Error(`NEXT_REDIRECT ${url}`)
    })
    notFound.mockImplementation(() => {
      throw new Error('NEXT_NOT_FOUND')
    })
  })

  it('/dashboard/create-project: crumbs back to All projects and Organizations, no local header', async () => {
    getSessionUser.mockResolvedValue(ada)
    const { default: Page } = await import('@/app/dashboard/create-project/page')
    const html = renderToStaticMarkup(await Page())
    expect(link(html, '/organizations', 'Organizations')).toBe(true)
    expect(link(html, '/dashboard', 'All projects')).toBe(true)
    expect(html).toContain('New project')
    expect(html).toContain('data-client="create-project"')
    expect(html).not.toContain('Back to Dashboard')
    expect(html).toMatch(/>AL<\/button>/)
  })

  it('/dashboard/settings: crumb back to Organizations', async () => {
    getSessionUser.mockResolvedValue(ada)
    const { default: Page } = await import('@/app/dashboard/settings/page')
    const html = renderToStaticMarkup(await Page())
    expect(link(html, '/organizations', 'Organizations')).toBe(true)
    expect(html).toContain('Panel settings')
    expect(html).toContain('data-client="settings"')
  })

  it('/dashboard/projects/[id]/configure: crumbs back to the project, its organization and the list', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue({ id: 'p1', name: 'Shop', organizationId: 'o1', ownerId: 'u9' })
    loadOrgAccess.mockResolvedValue({ role: 'member', permissions: [] })
    orgFind.mockResolvedValue({ id: 'o1', name: 'Acme' })
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    const html = renderToStaticMarkup(await Page({ params: Promise.resolve({ id: 'p1' }) }))
    expect(link(html, '/organizations', 'Organizations')).toBe(true)
    expect(link(html, '/org/o1', 'Acme')).toBe(true)
    expect(link(html, '/project/p1', 'Shop')).toBe(true)
    expect(html).toContain('Configure')
    expect(html).toContain('data-client="configure"')
  })

  it('configure: a personal project (no organization) still links back to the project', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue({ id: 'p2', name: 'Mine', organizationId: null, ownerId: 'u1' })
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    const html = renderToStaticMarkup(await Page({ params: Promise.resolve({ id: 'p2' }) }))
    expect(link(html, '/project/p2', 'Mine')).toBe(true)
    expect(orgFind).not.toHaveBeenCalled()
  })

  it.each([
    ['create-project', '/dashboard/create-project', () => import('@/app/dashboard/create-project/page'), undefined],
    ['settings', '/dashboard/settings', () => import('@/app/dashboard/settings/page'), undefined],
    [
      'configure',
      '/dashboard/projects/p1/configure',
      () => import('@/app/dashboard/projects/[id]/configure/page'),
      { params: Promise.resolve({ id: 'p1' }) },
    ],
  ])('%s sends a visitor without a session to the login page and reads nothing', async (_n, next, load, props) => {
    getSessionUser.mockResolvedValue(null)
    const { default: Page } = (await load()) as { default: (p?: unknown) => Promise<unknown> }
    await expect(Page(props)).rejects.toThrow(`NEXT_REDIRECT /auth/login?next=${next}`)
    expect(projectFind).not.toHaveBeenCalled()
  })

  it('configure: another tenant\'s project is a 404 and its name is never rendered', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue({ id: 'p3', name: 'Secret-Project-Name', organizationId: 'o2', ownerId: 'u9' })
    loadOrgAccess.mockResolvedValue(null)
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    await expect(Page({ params: Promise.resolve({ id: 'p3' }) })).rejects.toThrow('NEXT_NOT_FOUND')
    expect(orgFind).not.toHaveBeenCalled()
  })

  it('configure: someone else\'s personal project is a 404', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue({ id: 'p4', name: 'Theirs', organizationId: null, ownerId: 'u9' })
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    await expect(Page({ params: Promise.resolve({ id: 'p4' }) })).rejects.toThrow('NEXT_NOT_FOUND')
  })

  it('configure: an unknown id is a 404, and the login redirect keeps a hostile id inert', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue(null)
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    await expect(Page({ params: Promise.resolve({ id: 'nope' }) })).rejects.toThrow('NEXT_NOT_FOUND')

    getSessionUser.mockResolvedValue(null)
    await expect(Page({ params: Promise.resolve({ id: 'x?next=//evil.example&a=b#' }) })).rejects.toThrow(
      'NEXT_REDIRECT /auth/login?next=/dashboard/projects/x%3Fnext%3D%2F%2Fevil.example%26a%3Db%23/configure',
    )
  })

  it('configure: a project name with markup is escaped in the crumb', async () => {
    getSessionUser.mockResolvedValue(ada)
    projectFind.mockResolvedValue({ id: 'p5', name: '<img src=x onerror=alert(1)>æøå', organizationId: null, ownerId: 'u1' })
    const { default: Page } = await import('@/app/dashboard/projects/[id]/configure/page')
    const html = renderToStaticMarkup(await Page({ params: Promise.resolve({ id: 'p5' }) }))
    expect(html).not.toContain('<img src=x')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;æøå')
  })
})

describe('not-found page', () => {
  it('links back to Organizations and Home and names nothing about the request', async () => {
    const { default: NotFound } = await import('@/app/not-found')
    const html = renderToStaticMarkup(React.createElement(NotFound))
    expect(link(html, '/organizations', 'Back to Organizations')).toBe(true)
    expect(link(html, '/', 'Home')).toBe(true)
    expect(html).toContain('Page not found')
  })
})

describe('error page', () => {
  const secret = 'PrismaClientKnownRequestError: relation "Project" at /srv/app/db.ts:42 password=hunter2'

  it('links back to Organizations and Home and shows neither the message nor the digest', async () => {
    const { default: ErrorPage } = await import('@/app/error')
    const error = Object.assign(new Error(secret), { digest: '734978492' })
    const html = renderToStaticMarkup(React.createElement(ErrorPage, { error, reset: () => {} }))
    expect(link(html, '/organizations', 'Back to Organizations')).toBe(true)
    expect(link(html, '/', 'Home')).toBe(true)
    expect(html).toContain('Something went wrong')
    expect(html).toContain('Try again')
    expect(html).not.toContain('hunter2')
    expect(html).not.toContain('Prisma')
    expect(html).not.toContain('db.ts')
    expect(html).not.toContain('734978492')
  })

  it('escapes nothing it does not print: hostile message and digest never reach the markup', async () => {
    const { default: ErrorPage } = await import('@/app/error')
    const error = Object.assign(new Error('<script>alert(1)</script>æøå'), { digest: '<img src=x onerror=alert(1)>' })
    const html = renderToStaticMarkup(React.createElement(ErrorPage, { error, reset: () => {} }))
    expect(html).not.toContain('<script')
    expect(html).not.toContain('<img src=x')
    expect(html).not.toContain('æøå')
  })
})

describe('global error page', () => {
  const secret = 'PrismaClientKnownRequestError: relation "Project" at /srv/app/db.ts:42 password=hunter2'

  it('has its own html and body, links back and shows neither the message nor the digest', async () => {
    const { default: GlobalError } = await import('@/app/global-error')
    const error = Object.assign(new Error(secret), { digest: '734978492' })
    const html = renderToStaticMarkup(React.createElement(GlobalError as React.ComponentType<{ error: Error }>, { error }))
    expect(html.startsWith('<html')).toBe(true)
    expect(html).toContain('<body')
    expect(link(html, '/organizations', 'Back to Organizations')).toBe(true)
    expect(link(html, '/', 'Home')).toBe(true)
    expect(html).toContain('Try again')
    for (const leak of ['hunter2', 'Prisma', 'db.ts', '734978492']) expect(html).not.toContain(leak)
  })

  it('never reads the error prop and is a client component', async () => {
    const { readFileSync } = await import('node:fs')
    const src = readFileSync('src/app/global-error.tsx', 'utf8')
    expect(/^['"]use client['"]/.test(src.trimStart())).toBe(true)
    expect(/error\.(message|stack|digest)/.test(src)).toBe(false)
  })
})
