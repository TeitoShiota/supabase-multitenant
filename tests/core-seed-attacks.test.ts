import { execFile, execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { mkdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { promisify } from 'node:util'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  ensureCoreSeeded,
  isCoreSeeded,
  resolveCoreRepoUrl,
  seedCore,
  type GitRunner,
} from '@/lib/core-seed'

const execFileAsync = promisify(execFile)

/*
 * Attacks on the core-seeding path, run against REAL git and a local fixture repo (no network).
 * Each one is a way a fresh install, a restart or a hostile/mistaken env value used to leave the
 * panel unable to create any project, or leaked a credential.
 */

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

/** Real git, as the panel runs it (async, so concurrent seeds really overlap), recording each call. */
function realGit(calls: string[][] = [], beforeEach?: (args: string[]) => Promise<void>): GitRunner {
  return async (args, cwd, config = {}) => {
    calls.push(args)
    await beforeEach?.(args)
    const flags = Object.entries(config).flatMap(([k, v]) => ['-c', `${k}=${v}`])
    await execFileAsync('git', [...flags, ...args], {
      cwd,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    })
  }
}

/** Resolves once `n` callers are waiting: lines several seeds up on the same git step. */
function barrier(n: number): () => Promise<void> {
  let waiting = 0
  let release!: () => void
  const all = new Promise<void>((r) => (release = r))
  return () => {
    if (++waiting === n) release()
    return all
  }
}

let fixtureRoot: string
let upstream: string
let upstreamUrl: string

beforeAll(() => {
  fixtureRoot = mkdtempSync(path.join(tmpdir(), 'core-seed-fixture-'))
  upstream = path.join(fixtureRoot, 'supabase')
  upstreamUrl = `file://${upstream}`
  execFileSync('git', ['init', '-q', '-b', 'master', upstream])
  for (const [k, v] of [
    ['user.email', 't@example.test'],
    ['user.name', 't'],
    ['commit.gpgsign', 'false'],
    ['tag.gpgsign', 'false'],
    ['uploadpack.allowFilter', 'true'],
    ['uploadpack.allowAnySHA1InWant', 'true'],
  ]) {
    git(upstream, 'config', k, v)
  }
  // a commit without the template, then one with it (plus a big unrelated tree like the monorepo)
  writeFileSync(path.join(upstream, 'README.md'), 'no template yet\n')
  git(upstream, 'add', '-A')
  git(upstream, 'commit', '-q', '-m', 'no docker')
  git(upstream, 'tag', 'no-docker')
  execFileSync('mkdir', ['-p', path.join(upstream, 'docker/volumes/db'), path.join(upstream, 'apps/studio')])
  writeFileSync(path.join(upstream, 'docker/docker-compose.yml'), 'name: supabase\n')
  writeFileSync(path.join(upstream, 'docker/volumes/db/roles.sql'), '-- roles\n')
  writeFileSync(path.join(upstream, 'apps/studio/huge.bin'), 'x'.repeat(256 * 1024))
  git(upstream, 'add', '-A')
  git(upstream, 'commit', '-q', '-m', 'template')
  git(upstream, 'tag', 'v1')
})

afterAll(() => rmSync(fixtureRoot, { recursive: true, force: true }))

describe('core seeding under attack (real git)', () => {
  let root: string
  let coreDir: string
  let env: Record<string, string>
  const savedEnv = { ...process.env }

  beforeEach(() => {
    root = mkdtempSync(path.join(tmpdir(), 'core-seed-attack-'))
    coreDir = path.join(root, 'core')
    env = { SUPABASE_CORE_REPO_URL: upstreamUrl, SUPABASE_CORE_REF: 'v1' }
  })

  afterEach(() => {
    process.env = { ...savedEnv }
    vi.restoreAllMocks()
    rmSync(root, { recursive: true, force: true })
  })

  it('a seed killed during checkout leaves no core/docker that counts as seeded, and the retry heals', async () => {
    // the process dies after git has written part of the template (timeout, restart, disk full)
    const dying: GitRunner = async (args, cwd, config) => {
      await realGit()(args.includes('checkout') ? ['status'] : args, cwd, config)
      if (args.includes('checkout')) {
        await mkdir(path.join(cwd, 'docker'), { recursive: true })
        await writeFile(path.join(cwd, 'docker', 'docker-compose.yml'), 'name: sup') // truncated
        throw new Error('killed')
      }
    }
    await expect(seedCore(coreDir, { env, run: dying })).rejects.toThrow(/killed/)
    expect(await isCoreSeeded(coreDir)).toBe(false)

    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    expect(readFileSync(path.join(coreDir, 'docker/docker-compose.yml'), 'utf8')).toBe('name: supabase\n')
  })

  it('a fetch killed with SIGKILL (stale shallow.lock in core/) does not block every later seed', async () => {
    await mkdir(path.join(coreDir, '.git'), { recursive: true })
    git(coreDir, 'init', '-q')
    writeFileSync(path.join(coreDir, '.git', 'shallow.lock'), '')
    writeFileSync(path.join(coreDir, '.git', 'index.lock'), '')

    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    expect(await isCoreSeeded(coreDir)).toBe(true)
  })

  it('an empty core/docker (what Docker creates for a missing bind source) is re-seeded, not copied', async () => {
    await mkdir(path.join(coreDir, 'docker'), { recursive: true })
    expect(await isCoreSeeded(coreDir)).toBe(false)

    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    expect(existsSync(path.join(coreDir, 'docker/docker-compose.yml'))).toBe(true)
  })

  it('a core/docker with content but no compose file is left alone and reported', async () => {
    await mkdir(path.join(coreDir, 'docker'), { recursive: true })
    writeFileSync(path.join(coreDir, 'docker', 'operator-notes.txt'), 'keep me')

    await expect(ensureCoreSeeded(coreDir, { env, run: realGit() })).rejects.toThrow(/remove it to re-seed/)
    expect(readFileSync(path.join(coreDir, 'docker', 'operator-notes.txt'), 'utf8')).toBe('keep me')
  })

  it('a ref without docker/docker-compose.yml fails the seed and leaves nothing behind', async () => {
    await expect(
      ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: 'no-docker' }, run: realGit() }),
    ).rejects.toThrow(/no-docker.*has no docker\/docker-compose\.yml/)
    expect(await isCoreSeeded(coreDir)).toBe(false)
    expect(readdirSync(coreDir)).toEqual([])
  })

  it('an unknown ref (network/typo) fails with the ref named and leaves nothing behind', async () => {
    await expect(
      ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: 'v9-does-not-exist' }, run: realGit() }),
    ).rejects.toThrow(/v9-does-not-exist/)
    expect(readdirSync(coreDir)).toEqual([])
  })

  it('seeds only docker/, not the whole monorepo (~1.5 GB upstream)', async () => {
    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    expect(existsSync(path.join(coreDir, 'docker/volumes/db/roles.sql'))).toBe(true)
    expect(existsSync(path.join(coreDir, 'apps'))).toBe(false)
    expect(existsSync(path.join(coreDir, 'README.md'))).toBe(false)
  })

  it('pins a full SHA and records what was seeded', async () => {
    const sha = git(upstream, 'rev-parse', 'v1')
    await ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: sha }, run: realGit() })
    expect(readFileSync(path.join(coreDir, '.seeded-ref'), 'utf8')).toBe(`${sha} ${sha}\n`)
  })

  it('seeds a core/ owned by another user (panel runs as root, DATA_PATH belongs to the host user)', async () => {
    // git's own switch for "this repo belongs to someone else" (what the panel container hits). It
    // applies to the fixture "remote" too, so trust only that one through a throwaway global config.
    const globalConfig = path.join(root, 'gitconfig')
    writeFileSync(globalConfig, `[safe]\n\tdirectory = ${upstream}\n\tdirectory = ${upstream}/.git\n`)
    process.env.GIT_CONFIG_GLOBAL = globalConfig
    process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = '1'
    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    expect(await isCoreSeeded(coreDir)).toBe(true)
  })

  it('two panel processes seeding at once both end with one complete template', async () => {
    // ensureCoreSeeded() only dedupes inside one process; seedCore() is what two replicas (or a
    // panel restart racing the old process) run. Line all three up on the same git step.
    const atFetch = barrier(3)
    const atCheckout = barrier(3)
    const sync = (args: string[]) =>
      args.includes('fetch') ? atFetch() : args.includes('checkout') ? atCheckout() : Promise.resolve()
    const results = await Promise.allSettled([
      seedCore(coreDir, { env, run: realGit([], sync) }),
      seedCore(coreDir, { env, run: realGit([], sync) }),
      seedCore(coreDir, { env, run: realGit([], sync) }),
    ])
    expect(results.map((r) => (r.status === 'rejected' ? String(r.reason) : r.status))).toEqual([
      'fulfilled',
      'fulfilled',
      'fulfilled',
    ])
    expect(readFileSync(path.join(coreDir, 'docker/docker-compose.yml'), 'utf8')).toBe('name: supabase\n')
    expect(readdirSync(coreDir).filter((n) => n.startsWith('.seed-'))).toEqual([])
  })

  it('never puts a credential from SUPABASE_CORE_REPO_URL into argv or an error message', async () => {
    const calls: string[][] = []
    const url = 'http://deploy:s3cr3t-token@127.0.0.1:9/supabase.git' // port 9: refused at once
    const error = await ensureCoreSeeded(coreDir, {
      env: { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'v1' },
      run: realGit(calls),
    }).catch((e: Error) => e)
    expect(error).toBeInstanceOf(Error)
    expect((error as Error).message).not.toContain('s3cr3t-token')
    expect(JSON.stringify(calls)).not.toContain('s3cr3t-token')
  })

  it('the default runner (config through GIT_CONFIG_*) seeds only docker/ at the ref', async () => {
    await ensureCoreSeeded(coreDir, { env })
    expect(readFileSync(path.join(coreDir, 'docker/docker-compose.yml'), 'utf8')).toBe('name: supabase\n')
    expect(readdirSync(coreDir).sort()).toEqual(['.seeded-ref', 'docker'])
  })

  it('the default runner keeps the URL out of argv and still redacts git errors', async () => {
    const url = 'http://deploy:s3cr3t-token@127.0.0.1:9/supabase.git'
    const error = await ensureCoreSeeded(coreDir, { env: { SUPABASE_CORE_REPO_URL: url } }).catch(
      (e: Error) => e,
    )
    expect(error).toBeInstanceOf(Error)
    expect((error as Error).message).toMatch(/Could not seed/)
    expect((error as Error).message).not.toContain('s3cr3t-token')
  })

  it.each([
    'ext::sh -c touch% /tmp/pwned',
    'ext::touch',
    'fd::3',
    'evil::https://example.test/x',
    '--upload-pack=touch /tmp/pwned',
    '-oProxyCommand=touch /tmp/pwned',
    'https://example.test/x\nSUPABASE_CORE_REF=main',
    'https://example.test/x\u0000',
    '/etc',
    '',
  ])('refuses SUPABASE_CORE_REPO_URL %j (or falls back to the default when blank)', (url) => {
    if (url === '') {
      expect(resolveCoreRepoUrl({ SUPABASE_CORE_REPO_URL: url })).toBe('https://github.com/supabase/supabase')
      return
    }
    expect(() => resolveCoreRepoUrl({ SUPABASE_CORE_REPO_URL: url })).toThrow(/SUPABASE_CORE_REPO_URL/)
  })

  it('an invalid ref never reaches git, and nothing is created', async () => {
    const calls: string[][] = []
    for (const ref of ['--upload-pack=touch /tmp/x', 'main:refs/heads/x', 'æøå', 'v1\u0000', 'x'.repeat(300)]) {
      await expect(
        ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: ref }, run: realGit(calls) }),
      ).rejects.toThrow(/SUPABASE_CORE_REF/)
    }
    expect(calls).toEqual([])
    expect(existsSync(coreDir)).toBe(false)
  })

  it('warns once when an existing core was seeded at another ref than the configured one', async () => {
    await ensureCoreSeeded(coreDir, { env, run: realGit() })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const calls: string[][] = []
    await ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: 'v2' }, run: realGit(calls) })
    await ensureCoreSeeded(coreDir, { env: { ...env, SUPABASE_CORE_REF: 'v2' }, run: realGit(calls) })
    expect(calls).toEqual([]) // never re-pinned behind the operator's back
    expect(warn).toHaveBeenCalledTimes(1)
    expect(warn.mock.calls[0][0]).toMatch(/seeded at v1.*configured ref is v2/)
  })
})
