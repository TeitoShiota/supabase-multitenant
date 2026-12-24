import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  DEFAULT_CORE_REF,
  DEFAULT_CORE_REPO_URL,
  ensureCoreSeeded,
  isCoreSeeded,
  resolveCoreRef,
  resolveCoreRepoUrl,
  seedCore,
  type GitRunner,
} from '@/lib/core-seed'

describe('resolveCoreRef', () => {
  it('defaults to the pinned ref, never a moving branch', () => {
    expect(resolveCoreRef({})).toBe(DEFAULT_CORE_REF)
    expect(DEFAULT_CORE_REF).toMatch(/^([0-9a-f]{40}|v[0-9][0-9A-Za-z._-]*)$/)
    expect(['main', 'master', 'HEAD', 'develop']).not.toContain(DEFAULT_CORE_REF)
  })

  it('takes SUPABASE_CORE_REF from the environment', () => {
    expect(resolveCoreRef({ SUPABASE_CORE_REF: 'v1.26.08' })).toBe('v1.26.08')
    expect(resolveCoreRef({ SUPABASE_CORE_REF: '  abc1234  ' })).toBe('abc1234')
  })

  it('treats a blank value as unset', () => {
    expect(resolveCoreRef({ SUPABASE_CORE_REF: '' })).toBe(DEFAULT_CORE_REF)
    expect(resolveCoreRef({ SUPABASE_CORE_REF: '   ' })).toBe(DEFAULT_CORE_REF)
  })

  it.each(['--upload-pack=evil', '-x', 'a b', 'a;b', '$(id)', 'a\nb', 'a..b'])(
    'rejects an unsafe ref %j',
    (ref) => {
      expect(() => resolveCoreRef({ SUPABASE_CORE_REF: ref })).toThrow(/SUPABASE_CORE_REF/)
    },
  )
})

describe('resolveCoreRepoUrl', () => {
  it('defaults to upstream supabase and honours SUPABASE_CORE_REPO_URL', () => {
    expect(resolveCoreRepoUrl({})).toBe(DEFAULT_CORE_REPO_URL)
    expect(resolveCoreRepoUrl({ SUPABASE_CORE_REPO_URL: 'https://example.test/s.git' })).toBe(
      'https://example.test/s.git',
    )
  })

  it('rejects a value that git would read as an option', () => {
    expect(() => resolveCoreRepoUrl({ SUPABASE_CORE_REPO_URL: '--upload-pack=x' })).toThrow(
      /SUPABASE_CORE_REPO_URL/,
    )
  })
})

describe('core seeding', () => {
  let root: string
  let coreDir: string

  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'core-seed-'))
    coreDir = path.join(root, 'core')
  })

  afterEach(async () => {
    await rm(root, { recursive: true, force: true })
  })

  /** Fake git: the checkout step "produces" docker/docker-compose.yml like the real repo. */
  function fakeGit(): { run: GitRunner; calls: string[][] } {
    const calls: string[][] = []
    const run: GitRunner = vi.fn(async (args: string[], cwd: string) => {
      calls.push(args)
      if (args.includes('init')) await mkdir(path.join(cwd, '.git'), { recursive: true })
      if (args.includes('checkout')) {
        await mkdir(path.join(cwd, 'docker'), { recursive: true })
        await writeFile(path.join(cwd, 'docker', 'docker-compose.yml'), 'name: supabase\n')
      }
    })
    return { run, calls }
  }

  it('seedCore fetches exactly the configured ref at depth 1 and checks it out detached', async () => {
    const { run, calls } = fakeGit()
    await seedCore(coreDir, { env: { SUPABASE_CORE_REF: 'v1.26.08' }, run })

    const fetch = calls.find((c) => c.includes('fetch'))!
    expect(fetch).toEqual(expect.arrayContaining(['--depth', '1', 'origin', 'v1.26.08']))
    // the URL is config, never a positional argument git could read as an option
    expect(fetch).not.toContain(DEFAULT_CORE_REPO_URL)
    const checkout = calls.find((c) => c.includes('checkout'))!
    expect(checkout).toEqual(expect.arrayContaining(['--detach', 'FETCH_HEAD']))
    // never an unpinned clone of the default branch
    expect(calls.some((c) => c.includes('clone'))).toBe(false)
    expect(await isCoreSeeded(coreDir)).toBe(true)
  })

  it('seedCore uses the default pin when the env is unset', async () => {
    const { run, calls } = fakeGit()
    await seedCore(coreDir, { env: {}, run })
    expect(calls.find((c) => c.includes('fetch'))).toContain(DEFAULT_CORE_REF)
  })

  it('isCoreSeeded is false for a missing dir, an empty dir and a dir without docker/', async () => {
    expect(await isCoreSeeded(coreDir)).toBe(false)
    await mkdir(coreDir)
    expect(await isCoreSeeded(coreDir)).toBe(false)
    await writeFile(path.join(coreDir, 'README.md'), 'x')
    expect(await isCoreSeeded(coreDir)).toBe(false)
  })

  it('auto-seeds an empty core dir (what install.sh used to leave behind)', async () => {
    await mkdir(coreDir)
    const { run, calls } = fakeGit()
    await ensureCoreSeeded(coreDir, { env: {}, run })
    expect(calls.length).toBeGreaterThan(0)
    expect(await isCoreSeeded(coreDir)).toBe(true)
  })

  it('auto-seeds when core is missing entirely', async () => {
    const { run } = fakeGit()
    await ensureCoreSeeded(coreDir, { env: {}, run })
    expect(await isCoreSeeded(coreDir)).toBe(true)
  })

  it('does nothing when docker/ is already there', async () => {
    await mkdir(path.join(coreDir, 'docker'), { recursive: true })
    await writeFile(path.join(coreDir, 'docker', 'docker-compose.yml'), 'name: supabase\n')
    const { run, calls } = fakeGit()
    await ensureCoreSeeded(coreDir, { env: {}, run })
    expect(calls).toEqual([])
  })

  it('runs one seed for concurrent project creations', async () => {
    const { run, calls } = fakeGit()
    await Promise.all([
      ensureCoreSeeded(coreDir, { env: {}, run }),
      ensureCoreSeeded(coreDir, { env: {}, run }),
      ensureCoreSeeded(coreDir, { env: {}, run }),
    ])
    expect(calls.filter((c) => c.includes('fetch'))).toHaveLength(1)
  })

  it('names the ref and the cause when the seed fails, and retries next time', async () => {
    const failing: GitRunner = vi.fn(async () => {
      throw new Error('fatal: could not read from remote')
    })
    await expect(ensureCoreSeeded(coreDir, { env: { SUPABASE_CORE_REF: 'v9' }, run: failing })).rejects.toThrow(
      /v9[\s\S]*could not read from remote/,
    )
    const { run, calls } = fakeGit()
    await ensureCoreSeeded(coreDir, { env: {}, run })
    expect(calls.length).toBeGreaterThan(0)
  })
})
