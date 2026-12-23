import { beforeEach, describe, expect, it, vi } from 'vitest'

const calls: string[] = []

const mocks = vi.hoisted(() => ({
  ensureCoreSeeded: vi.fn(),
  projectCreate: vi.fn(),
  exec: vi.fn(),
}))

vi.mock('@/lib/db', () => ({
  prisma: { project: { create: mocks.projectCreate } },
}))
vi.mock('@/lib/core-seed', () => ({ ensureCoreSeeded: mocks.ensureCoreSeeded }))
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getCoreBasePath: () => '/nonexistent/core',
  getProjectsBasePath: () => '/nonexistent/projects',
}))
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  exec: mocks.exec,
}))
vi.mock('fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('fs')>()
  return { ...actual, promises: { ...actual.promises, mkdir: vi.fn(async () => undefined) } }
})

import { createProject } from '@/lib/project'

describe('createProject seeds the core template first', () => {
  beforeEach(() => {
    calls.length = 0
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    mocks.ensureCoreSeeded.mockReset()
    mocks.projectCreate.mockReset()
    mocks.exec.mockReset()
    mocks.projectCreate.mockImplementation(async () => {
      calls.push('db-row')
      return { id: 'p1', slug: 'x' }
    })
    // Stops the flow at the copy of core/docker: all that is needed here is that it is reached.
    mocks.exec.mockImplementation((cmd: string, ...rest: unknown[]) => {
      calls.push(`exec:${cmd}`)
      const cb = rest[rest.length - 1] as (err: Error | null) => void
      cb(new Error('stop after copy'))
    })
  })

  it('seeds before the DB row and before the copy of core/docker', async () => {
    mocks.ensureCoreSeeded.mockImplementation(async (dir: string) => {
      calls.push(`seed:${dir}`)
    })

    const result = await createProject('Acme', 'user-1')

    expect(result.success).toBe(false) // the mocked copy fails; only the order matters here
    expect(calls[0]).toBe('seed:/nonexistent/core')
    expect(calls[1]).toBe('db-row')
    expect(calls[2]).toMatch(/^exec:cp -r "\/nonexistent\/core\/docker"/)
  })

  it('returns success:false and writes no DB row when the seed fails', async () => {
    mocks.ensureCoreSeeded.mockRejectedValue(new Error('Could not seed the Supabase core template'))

    const result = await createProject('Acme', 'user-1')

    expect(result).toEqual({ success: false, error: 'Could not seed the Supabase core template' })
    expect(mocks.projectCreate).not.toHaveBeenCalled()
    expect(mocks.exec).not.toHaveBeenCalled()
  })
})
