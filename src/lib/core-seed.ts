import { promises as fs } from 'fs'
import * as path from 'path'
import { execFile } from 'child_process'
import { promisify } from 'util'

const execFileAsync = promisify(execFile)

type Env = Record<string, string | undefined>

export const DEFAULT_CORE_REPO_URL = 'https://github.com/supabase/supabase'

/**
 * Pinned `supabase/supabase` commit whose `docker/` template the panel is tested against.
 *
 * A commit, not a tag: the newest upstream tags (v1.26.x) still ship the Kong gateway and the old
 * service set, while the panel's compose rewriting (`api-gw`/Envoy, shared gateway) expects the
 * current template. Override with `SUPABASE_CORE_REF`: a tag, a branch or a FULL 40-character SHA
 * (a short SHA cannot be fetched at depth 1). The pin is applied when `core/` is first seeded; an
 * existing `core/docker` is never re-pinned, delete `core/` to re-seed. Bump this deliberately,
 * together with the image build, never implicitly.
 */
export const DEFAULT_CORE_REF = 'cb36bb53949a489adfae64cf62b7a1675555d5a3'

/** Runs `git <args>` (optionally in `cwd`). Injectable so tests never touch the network. */
export type GitRunner = (args: string[], cwd?: string) => Promise<void>

const defaultGit: GitRunner = async (args, cwd) => {
  await execFileAsync('git', args, { cwd, timeout: 10 * 60 * 1000 })
}

// A ref goes to `git fetch` as an argument: refuse anything git could read as an option and any
// character outside what branch/tag/SHA names use.
const SAFE_REF = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/

export function resolveCoreRef(env: Env = process.env): string {
  const ref = env.SUPABASE_CORE_REF?.trim()
  if (!ref) return DEFAULT_CORE_REF
  if (!SAFE_REF.test(ref) || ref.includes('..')) {
    throw new Error(`Invalid SUPABASE_CORE_REF: ${JSON.stringify(ref)}`)
  }
  return ref
}

export function resolveCoreRepoUrl(env: Env = process.env): string {
  const url = env.SUPABASE_CORE_REPO_URL?.trim()
  if (!url) return DEFAULT_CORE_REPO_URL
  if (url.startsWith('-') || /\s/.test(url)) {
    throw new Error(`Invalid SUPABASE_CORE_REPO_URL: ${JSON.stringify(url)}`)
  }
  return url
}

/** The core is usable once its `docker/` template exists (an empty dir from install.sh is not). */
export async function isCoreSeeded(coreDir: string): Promise<boolean> {
  return fs
    .stat(path.join(coreDir, 'docker'))
    .then((s) => s.isDirectory())
    .catch(() => false)
}

export interface SeedOptions {
  env?: Env
  run?: GitRunner
}

/** Fetch exactly the configured ref (depth 1) into `coreDir` and check it out detached. */
export async function seedCore(coreDir: string, opts: SeedOptions = {}): Promise<void> {
  const env = opts.env ?? process.env
  const run = opts.run ?? defaultGit
  const ref = resolveCoreRef(env)
  const repoUrl = resolveCoreRepoUrl(env)

  await fs.mkdir(coreDir, { recursive: true })
  try {
    // init is idempotent, so a half-seeded dir from an interrupted attempt is simply redone
    await run(['init', '--quiet'], coreDir)
    await run(['fetch', '--quiet', '--depth', '1', '--no-tags', repoUrl, ref], coreDir)
    await run(['-c', 'advice.detachedHead=false', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], coreDir)
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`Could not seed the Supabase core template at ref ${ref}: ${reason}`)
  }
}

const inflight = new Map<string, Promise<void>>()

/** Seed the core when `docker/` is missing; concurrent callers share one seed. */
export function ensureCoreSeeded(coreDir: string, opts: SeedOptions = {}): Promise<void> {
  const existing = inflight.get(coreDir)
  if (existing) return existing
  const task = (async () => {
    if (await isCoreSeeded(coreDir)) return
    await seedCore(coreDir, opts)
  })().finally(() => inflight.delete(coreDir))
  inflight.set(coreDir, task)
  return task
}
