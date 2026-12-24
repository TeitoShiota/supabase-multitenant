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
 * existing `core/docker` is never re-pinned (the panel logs a warning when the configured ref
 * differs), delete `core/docker` to re-seed. Bump this deliberately, together with the image
 * build, never implicitly.
 */
export const DEFAULT_CORE_REF = 'cb36bb53949a489adfae64cf62b7a1675555d5a3'

/** Written next to `docker/` after a seed: `<ref> <commit>`. Read to warn about pin drift. */
export const CORE_SEED_MARKER = '.seeded-ref'

/**
 * Runs `git <args>` in `cwd`. `config` is command-scope git config passed through the environment
 * (GIT_CONFIG_COUNT/KEY/VALUE), so values such as the repo URL never show up in argv or in the
 * "Command failed: ..." text of an error. Injectable so tests can fake or wrap git.
 */
export type GitRunner = (args: string[], cwd: string, config?: Record<string, string>) => Promise<void>

const defaultGit: GitRunner = async (args, cwd, config = {}) => {
  const entries = Object.entries(config)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_COUNT: String(entries.length),
  }
  entries.forEach(([key, value], i) => {
    env[`GIT_CONFIG_KEY_${i}`] = key
    env[`GIT_CONFIG_VALUE_${i}`] = value
  })
  await execFileAsync('git', args, { cwd, env, timeout: 10 * 60 * 1000 })
}

// A ref goes to `git fetch` as an argument: refuse anything git could read as an option and any
// character outside what branch/tag/SHA names use (no `:` refspecs, no `..` ranges).
const SAFE_REF = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/
const MAX_REF_LENGTH = 255

export function resolveCoreRef(env: Env = process.env): string {
  const ref = env.SUPABASE_CORE_REF?.trim()
  if (!ref) return DEFAULT_CORE_REF
  if (ref.length > MAX_REF_LENGTH || !SAFE_REF.test(ref) || ref.includes('..')) {
    throw new Error(`Invalid SUPABASE_CORE_REF: ${JSON.stringify(ref.slice(0, 80))}`)
  }
  return ref
}

const hasSpaceOrControl = (s: string) =>
  [...s].some((c) => c.charCodeAt(0) <= 0x20 || c.charCodeAt(0) === 0x7f)

// Plain transports only: `ext::<command>` runs a command and `<helper>::` starts a remote helper.
// Accepted: scheme URLs and the scp-like `user@host:path` form.
const ALLOWED_URL = /^((https?|ssh|git|file):\/\/.|\w[\w.-]*@\w[\w.-]*:(?!:))/i

export function resolveCoreRepoUrl(env: Env = process.env): string {
  const url = env.SUPABASE_CORE_REPO_URL?.trim()
  if (!url) return DEFAULT_CORE_REPO_URL
  if (!ALLOWED_URL.test(url) || url.includes('::') || hasSpaceOrControl(url)) {
    throw new Error(
      `Invalid SUPABASE_CORE_REPO_URL ${JSON.stringify(redactUrlCredentials(url).slice(0, 200))}: ` +
        'use an https://, http://, ssh://, git:// or file:// URL, or user@host:path',
    )
  }
  return url
}

/** Drop `user:password@` from every URL in `text`: a mirror URL may carry an access token. */
export function redactUrlCredentials(text: string): string {
  return text.replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, '$1')
}

/**
 * The core is usable once `docker/docker-compose.yml` exists. An empty `core/` (old install.sh)
 * or an empty `core/docker` (what Docker creates for a missing bind-mount source) is not.
 */
export async function isCoreSeeded(coreDir: string): Promise<boolean> {
  return fs
    .stat(path.join(coreDir, 'docker', 'docker-compose.yml'))
    .then((s) => s.isFile())
    .catch(() => false)
}

export interface SeedOptions {
  env?: Env
  run?: GitRunner
}

/** Staging dirs live inside core/ so the final rename never crosses a filesystem or bind mount. */
const STAGING_PREFIX = '.seed-'
/** Older than any live seed (git is killed after 10 min): safe to delete as a crash leftover. */
const STALE_STAGING_MS = 30 * 60 * 1000

/**
 * Fetch exactly the configured ref, depth 1 and without blobs outside `docker/` (a full checkout of
 * the monorepo is ~1.5 GB for a ~1 MB template), and move its `docker/` into `coreDir`.
 *
 * Everything happens in a fresh staging dir and `docker/` is renamed into place last, so
 * `core/docker` only ever appears complete: a seed killed halfway (timeout, restart, disk full,
 * network loss) leaves nothing that `isCoreSeeded()` accepts, and no lock file or half checkout
 * that would make the next attempt fail.
 */
export async function seedCore(coreDir: string, opts: SeedOptions = {}): Promise<void> {
  const env = opts.env ?? process.env
  const run = opts.run ?? defaultGit
  const ref = resolveCoreRef(env)
  const repoUrl = resolveCoreRepoUrl(env)

  await fs.mkdir(coreDir, { recursive: true })
  await removeStaleStaging(coreDir)
  const staging = await fs.mkdtemp(path.join(coreDir, STAGING_PREFIX))
  const config = {
    // the panel often runs as root while DATA_PATH belongs to another user, and git refuses such a
    // repo ("dubious ownership")
    'safe.directory': staging,
    'remote.origin.url': repoUrl,
    'remote.origin.promisor': 'true',
    'remote.origin.partialclonefilter': 'blob:none',
    'core.sparseCheckout': 'true',
    // never run a command named by the URL, whatever a system or global gitconfig allows
    'protocol.ext.allow': 'never',
    'advice.detachedHead': 'false',
  }
  try {
    await run(['init', '--quiet'], staging, config)
    await fs.mkdir(path.join(staging, '.git', 'info'), { recursive: true })
    await fs.writeFile(path.join(staging, '.git', 'info', 'sparse-checkout'), '/docker/\n')
    await run(['fetch', '--quiet', '--depth', '1', '--filter=blob:none', '--no-tags', 'origin', ref], staging, config)
    await run(['checkout', '--quiet', '--force', '--detach', 'FETCH_HEAD'], staging, config)
    if (!(await isCoreSeeded(staging))) throw new Error(`ref ${ref} has no docker/docker-compose.yml`)
    const head = (await fs.readFile(path.join(staging, '.git', 'HEAD'), 'utf8').catch(() => '')).trim()
    const commit = /^[0-9a-f]{40}$/.test(head) ? head : ''

    if (await isCoreSeeded(coreDir)) return // seeded meanwhile by another process: keep that one
    const target = path.join(coreDir, 'docker')
    // an empty leftover dir (e.g. created by Docker) may go; anything with content stays untouched
    await fs.rmdir(target).catch(() => undefined)
    try {
      await fs.rename(path.join(staging, 'docker'), target) // the commit point
    } catch (error) {
      if (await isCoreSeeded(coreDir)) return // lost a race: the winner's copy stands
      const code = (error as NodeJS.ErrnoException).code
      if (code === 'ENOTEMPTY' || code === 'EEXIST') {
        throw new Error(`${target} exists but has no docker-compose.yml; remove it to re-seed`)
      }
      throw error
    }
    await fs.writeFile(path.join(coreDir, CORE_SEED_MARKER), `${ref} ${commit}\n`)
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`Could not seed the Supabase core template at ref ${ref}: ${redactUrlCredentials(reason)}`)
  } finally {
    await fs.rm(staging, { recursive: true, force: true })
  }
}

async function removeStaleStaging(coreDir: string): Promise<void> {
  const now = Date.now()
  for (const name of await fs.readdir(coreDir)) {
    if (!name.startsWith(STAGING_PREFIX)) continue
    const dir = path.join(coreDir, name)
    const stat = await fs.stat(dir).catch(() => null)
    if (stat && now - stat.mtimeMs > STALE_STAGING_MS) await fs.rm(dir, { recursive: true, force: true })
  }
}

const driftWarned = new Set<string>()

/** An existing core is never re-pinned; say so once per process when the configured ref differs. */
async function warnOnPinDrift(coreDir: string, env: Env): Promise<void> {
  if (driftWarned.has(coreDir)) return
  let wanted: string
  try {
    wanted = resolveCoreRef(env)
  } catch (error) {
    wanted = error instanceof Error ? error.message : String(error)
  }
  const marker = await fs.readFile(path.join(coreDir, CORE_SEED_MARKER), 'utf8').catch(() => '')
  const seeded = marker.trim().split(/\s+/)[0] ?? ''
  if (seeded === wanted) return
  driftWarned.add(coreDir)
  console.warn(
    `The Supabase core template in ${coreDir} was seeded at ${seeded || 'an unrecorded ref'}, but ` +
      `the configured ref is ${wanted}. It is not re-pinned automatically; delete ` +
      `${path.join(coreDir, 'docker')} to re-seed.`,
  )
}

const inflight = new Map<string, Promise<void>>()

/** Seed the core when it is missing; concurrent callers in this process share one seed. */
export function ensureCoreSeeded(coreDir: string, opts: SeedOptions = {}): Promise<void> {
  const existing = inflight.get(coreDir)
  if (existing) return existing
  const task = (async () => {
    if (await isCoreSeeded(coreDir)) return warnOnPinDrift(coreDir, opts.env ?? process.env)
    await seedCore(coreDir, opts)
  })().finally(() => inflight.delete(coreDir))
  inflight.set(coreDir, task)
  return task
}
