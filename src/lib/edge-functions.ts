import { exec } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { promises as fs } from 'node:fs'
import path from 'node:path'
import { promisify } from 'node:util'

import { getProjectsBasePath } from './paths'
import { ServiceGroupError, runUnlessDeleting } from './service-groups'
import { TarError, readTarGz, type TarFile, type TarLimits } from './tar-archive'

const execAsync = promisify(exec)

/**
 * Edge functions managed from the panel (#149).
 *
 * The edge runtime's `main` router serves `/functions/v1/<name>` by starting a worker for the
 * folder `volumes/functions/<name>` on each request, so deploying is writing that folder and
 * deleting is removing it. No container restart is needed for a new or changed function.
 */

/** Folders that belong to the runtime, not to the user. */
const RESERVED = new Set(['main'])

export const FUNCTION_NAME = /^[a-z0-9][a-z0-9_-]{0,62}$/

export class EdgeFunctionError extends Error {
  constructor(
    message: string,
    readonly status = 400
  ) {
    super(message)
    this.name = 'EdgeFunctionError'
  }
}

/** Validate a function name: lowercase letters, digits, `-` and `_`, and never a runtime folder. */
export function assertFunctionName(name: unknown): string {
  if (typeof name !== 'string' || !FUNCTION_NAME.test(name)) {
    throw new EdgeFunctionError(
      'Function names use lowercase letters, digits, "-" and "_", start with a letter or digit, and are at most 63 characters'
    )
  }
  if (RESERVED.has(name)) throw new EdgeFunctionError(`"${name}" is reserved by the edge runtime`)
  return name
}

/** Max source size accepted from the panel (one file). */
export const MAX_SOURCE_BYTES = 512 * 1024

export function functionsDir(slug: string): string {
  return path.join(getProjectsBasePath(), slug, 'docker', 'volumes', 'functions')
}

export interface EdgeFunctionInfo {
  name: string
  updatedAt: string
  /** Total bytes of every file in the function's folder (just `index.ts` for a single-file function). */
  sizeBytes: number
  /** Number of files in the function's folder. */
  files: number
}

export interface DeployedFunction extends EdgeFunctionInfo {
  /** An earlier version existed, so running workers may still hold it. */
  replaced: boolean
}

export interface SharedInfo {
  files: number
  sizeBytes: number
  updatedAt: string
}

export interface DeployedShared {
  /** Files carried by this upload. */
  files: number
  /** Files in `_shared` after the upload, and their total size. */
  totalFiles: number
  sizeBytes: number
  updatedAt: string
  /** `_shared` existed before this upload. */
  replaced: boolean
  mode: 'merge' | 'replace'
}

/** The folder next to the function folders that `import ... from '../_shared/x.ts'` resolves into. */
export const SHARED_DIR = '_shared'

/** Hard ceiling for the configurable upload limit; keeps the in-memory body (and the gunzip cap) bounded. */
export const MAX_UPLOAD_CEILING = 64 * 1024 * 1024
const DEFAULT_UPLOAD_BYTES = 20 * 1024 * 1024
const MIN_UPLOAD_BYTES = 1024

/**
 * Limits for an uploaded function folder or `_shared` archive (ADR-0004). `FUNCTIONS_MAX_UPLOAD_BYTES`
 * sets the total uncompressed size; a missing, malformed or zero value keeps the default rather than
 * silently disabling the limit, and a huge one is clamped to the body limit the server can carry.
 */
export function uploadLimits(env: Record<string, string | undefined> = process.env): TarLimits {
  const raw = env.FUNCTIONS_MAX_UPLOAD_BYTES
  let maxBytes = DEFAULT_UPLOAD_BYTES
  if (typeof raw === 'string' && /^[0-9]{1,15}$/.test(raw) && Number(raw) > 0) {
    maxBytes = Math.min(Math.max(Number(raw), MIN_UPLOAD_BYTES), MAX_UPLOAD_CEILING)
  }
  return { maxBytes, maxFiles: 5000, maxDepth: 16 }
}

interface TreeStats {
  files: number
  sizeBytes: number
  newest: number
}

/** Regular files under `dir` (relative paths, sorted). Symlinks and special files are not followed or counted. */
async function walkFiles(dir: string): Promise<Array<{ rel: string; size: number; mtimeMs: number }>> {
  const out: Array<{ rel: string; size: number; mtimeMs: number }> = []
  const walk = async (current: string, prefix: string) => {
    for (const entry of await fs.readdir(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name)
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name
      if (entry.isDirectory()) await walk(full, rel)
      else if (entry.isFile()) {
        const stat = await fs.stat(full)
        out.push({ rel, size: stat.size, mtimeMs: stat.mtimeMs })
      }
    }
  }
  await walk(dir, '')
  return out.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
}

async function treeStats(dir: string): Promise<TreeStats> {
  const files = await walkFiles(dir)
  return {
    files: files.length,
    sizeBytes: files.reduce((n, f) => n + f.size, 0),
    newest: files.reduce((n, f) => Math.max(n, f.mtimeMs), 0),
  }
}

const isEnoent = (error: unknown) => (error as NodeJS.ErrnoException).code === 'ENOENT'

export async function listFunctions(slug: string): Promise<EdgeFunctionInfo[]> {
  const dir = functionsDir(slug)
  let entries: import('node:fs').Dirent[]
  try {
    entries = await fs.readdir(dir, { withFileTypes: true })
  } catch (error) {
    if (isEnoent(error)) return []
    throw error
  }
  const out: EdgeFunctionInfo[] = []
  for (const entry of entries) {
    if (!entry.isDirectory() || RESERVED.has(entry.name) || !FUNCTION_NAME.test(entry.name)) continue
    try {
      await fs.stat(path.join(dir, entry.name, 'index.ts'))
      const stats = await treeStats(path.join(dir, entry.name))
      out.push({
        name: entry.name,
        updatedAt: new Date(stats.newest).toISOString(),
        sizeBytes: stats.sizeBytes,
        files: stats.files,
      })
    } catch {
      // A folder without index.ts is not a deployable function.
    }
  }
  return out.sort((a, b) => a.name.localeCompare(b.name))
}

/** The relative paths of every file in a function's folder, sorted. */
export async function listFunctionFiles(slug: string, name: string): Promise<string[]> {
  assertFunctionName(name)
  try {
    return (await walkFiles(path.join(functionsDir(slug), name))).map((f) => f.rel)
  } catch (error) {
    if (isEnoent(error)) throw new EdgeFunctionError(`Function "${name}" does not exist`, 404)
    throw error
  }
}

/** What `_shared` holds, or null when the project has none. */
export async function sharedInfo(slug: string): Promise<SharedInfo | null> {
  const dir = path.join(functionsDir(slug), SHARED_DIR)
  try {
    const stats = await treeStats(dir)
    return { files: stats.files, sizeBytes: stats.sizeBytes, updatedAt: new Date(stats.newest).toISOString() }
  } catch (error) {
    if (isEnoent(error) || (error as NodeJS.ErrnoException).code === 'ENOTDIR') return null
    throw error
  }
}

export async function readFunctionSource(slug: string, name: string): Promise<string> {
  assertFunctionName(name)
  try {
    return await fs.readFile(path.join(functionsDir(slug), name, 'index.ts'), 'utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new EdgeFunctionError(`Function "${name}" does not exist`, 404)
    }
    throw error
  }
}

/** Write (create or replace) a function's `index.ts`, atomically. Other files in the folder are left alone. */
export async function deployFunction(
  slug: string,
  name: string,
  source: unknown,
  hooks: DeployHooks = {}
): Promise<DeployedFunction> {
  assertFunctionName(name)
  if (typeof source !== 'string' || source.trim() === '') {
    throw new EdgeFunctionError('`source` must be the non-empty contents of index.ts')
  }
  if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
    throw new EdgeFunctionError(`Function source is larger than ${MAX_SOURCE_BYTES / 1024} KiB`)
  }
  return withLiveProject(slug, async () => {
    const dir = path.join(functionsDir(slug), name)
    await ensureFunctionsDir(slug)
    await fs.mkdir(dir).catch((error) => {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    })
    const target = path.join(dir, 'index.ts')
    const replaced = await fs
      .access(target)
      .then(() => true)
      .catch(() => false)
    const tmp = `${target}.tmp-${process.pid}-${Date.now()}`
    await fs.writeFile(tmp, source, { mode: 0o644 })
    await fs.rename(tmp, target)
    const stats = await treeStats(dir)
    return {
      name,
      updatedAt: new Date(stats.newest).toISOString(),
      sizeBytes: stats.sizeBytes,
      files: stats.files,
      replaced,
    }
  }, (result) => (result.replaced && hooks.onReplaced ? hooks.onReplaced() : Promise.resolve()))
}

// ---------------------------------------------------------------------------------------------
// Multi-file upload (ADR-0004)
// ---------------------------------------------------------------------------------------------

/** One writer per project at a time: a swap is two renames and must not interleave with another. */
const projectLocks = new Map<string, Promise<unknown>>()

function withProjectLock<T>(slug: string, task: () => Promise<T>): Promise<T> {
  const previous = projectLocks.get(slug) ?? Promise.resolve()
  const run = previous.then(task, task)
  const tail = run.catch(() => undefined)
  projectLocks.set(slug, tail)
  void tail.then(() => {
    if (projectLocks.get(slug) === tail) projectLocks.delete(slug)
  })
  return run
}

/**
 * Run a write to a project's functions folder only while the project exists and is not being
 * deleted. Every deploy path ends in `mkdir -p`, so without this an upload whose body finished
 * after `DELETE /api/projects/:id` recreated `projects/<slug>/docker/volumes/functions/<name>` for
 * a project that was gone. Two checks: a delete that is running, or ran while this call waited,
 * refuses it (the same owner check resume and redeploy use); and the project's `docker/` folder
 * must still be there, because a folder is the only trace a finished delete leaves.
 */
function withLiveProject<T>(
  slug: string,
  task: () => Promise<T>,
  after?: (result: T) => Promise<unknown>
): Promise<T> {
  const dockerDir = path.join(getProjectsBasePath(), slug, 'docker')
  const gone = () => new EdgeFunctionError('The project does not exist or is being deleted; nothing was stored', 404)
  return runUnlessDeleting(dockerDir, async () => {
    const stat = await fs.lstat(dockerDir).catch(() => null)
    if (!stat?.isDirectory()) throw gone()
    const result = await withProjectLock(slug, task)
    // The runtime restart runs here, still inside the project's lifecycle queue: a pause or a
    // functions-group disable queued behind this call runs after the restart, never between the
    // write and the restart (a restart starts a stopped container).
    if (after) await after(result)
    return result
  }).catch((error) => {
    if (error instanceof ServiceGroupError) throw gone()
    // The folder was removed under us after the check above. Nothing below creates a parent
    // (non-recursive mkdir only), so a vanished project ends here instead of coming back.
    if (isEnoent(error)) throw gone()
    throw error
  })
}

/**
 * Make sure `docker/volumes/functions` exists, creating at most that one folder. Nothing at or
 * above `docker/volumes` is ever created: a project folder that is gone stays gone (ENOENT -> 404).
 */
async function ensureFunctionsDir(slug: string): Promise<void> {
  await fs.mkdir(functionsDir(slug)).catch((error) => {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  })
}

/** Called once, inside the project's lifecycle queue, when a deploy replaced something. */
export interface DeployHooks {
  onReplaced?: () => Promise<unknown>
}

const STAGING_PREFIX = '.fn-staging-'
/** A staging folder this old was left by a crashed deploy; no live deploy takes this long. */
const STAGING_STALE_MS = 60 * 60 * 1000

/** Turn the tar reader's errors into the panel's own, keeping the status (400, or 413 for size). */
async function readArchive(archive: Buffer, limits: TarLimits): Promise<TarFile[]> {
  if (!Buffer.isBuffer(archive) || archive.length === 0) throw new EdgeFunctionError('The upload is empty')
  try {
    return await readTarGz(archive, limits)
  } catch (error) {
    if (error instanceof TarError) throw new EdgeFunctionError(error.message, error.status)
    throw error
  }
}

/** Remove staging folders a crashed deploy left behind. Never touches a recent one (another deploy may own it). */
async function removeStaleStaging(volumes: string): Promise<void> {
  let entries: import('node:fs').Dirent[]
  try {
    entries = await fs.readdir(volumes, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith(STAGING_PREFIX)) continue
    const full = path.join(volumes, entry.name)
    try {
      const stat = await fs.stat(full)
      if (Date.now() - stat.mtimeMs > STAGING_STALE_MS) await fs.rm(full, { recursive: true, force: true })
    } catch {
      // Gone already, or not ours to remove: leave it.
    }
  }
}

async function writeTree(root: string, files: Array<{ path: string; data: Buffer }>): Promise<void> {
  // Modes are set explicitly after creation: mkdir/writeFile modes are masked by the process umask, and
  // a 077 umask would leave a tree the runtime's unprivileged user cannot read.
  const dirs = new Set<string>()
  const ensureDir = async (dir: string) => {
    if (dirs.has(dir)) return
    if (dir !== root) await ensureDir(path.dirname(dir))
    await fs.mkdir(dir, { mode: 0o755 }).catch((error) => {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    })
    await fs.chmod(dir, 0o755)
    dirs.add(dir)
  }
  await ensureDir(root)
  for (const file of files) {
    const target = path.join(root, ...file.path.split('/'))
    await ensureDir(path.dirname(target))
    // `wx`: the reader guarantees unique paths, so an existing file here is a bug, not something to overwrite.
    await fs.writeFile(target, file.data, { mode: 0o644, flag: 'wx' })
    await fs.chmod(target, 0o644)
  }
}

/**
 * Put `fresh` at `target`, moving what was there into `trash` first. If the second rename fails the
 * old folder is moved back, so a failed deploy leaves the previous version serving. Returns whether
 * something was replaced.
 */
async function swapIn(fresh: string, target: string, trash: string): Promise<boolean> {
  const existed = await fs
    .lstat(target)
    .then(() => true)
    .catch((error) => {
      if (isEnoent(error)) return false
      throw error
    })
  if (existed) await fs.rename(target, trash)
  try {
    await fs.rename(fresh, target)
  } catch (error) {
    if (existed) await fs.rename(trash, target).catch(() => undefined)
    throw error
  }
  return existed
}

/** Run `build` against a fresh staging folder under `volumes`, and remove the folder afterwards, whatever happens. */
async function withStaging<T>(slug: string, build: (stage: string) => Promise<T>): Promise<T> {
  const volumes = path.dirname(functionsDir(slug))
  await ensureFunctionsDir(slug)
  await removeStaleStaging(volumes)
  const stage = path.join(volumes, `${STAGING_PREFIX}${randomBytes(6).toString('hex')}`)
  await fs.mkdir(stage, { mode: 0o700 })
  try {
    return await build(stage)
  } finally {
    await fs.rm(stage, { recursive: true, force: true })
  }
}

/**
 * Deploy a function folder from a `.tar.gz` whose root is the folder's content (`index.ts` at the
 * top, like `tar czf fn.tgz -C supabase/functions/<name> .`). Replaces the whole folder, so files
 * from the previous deploy disappear. The archive is validated and written to a staging folder
 * first; the live folder is swapped only when everything succeeded.
 */
export async function deployFunctionArchive(
  slug: string,
  name: string,
  archive: Buffer,
  hooks: DeployHooks = {}
): Promise<DeployedFunction> {
  assertFunctionName(name)
  const files = await readArchive(archive, uploadLimits())
  if (!files.some((f) => f.path === 'index.ts')) {
    throw new EdgeFunctionError(
      'The archive must have index.ts at its root (archive the function folder\'s content, e.g. `tar czf fn.tgz -C supabase/functions/<name> .`)'
    )
  }
  return withLiveProject(slug, () =>
    withStaging(slug, async (stage) => {
      const fresh = path.join(stage, 'new')
      await writeTree(fresh, files)
      const replaced = await swapIn(fresh, path.join(functionsDir(slug), name), path.join(stage, 'old'))
      const stats = await treeStats(path.join(functionsDir(slug), name))
      return {
        name,
        updatedAt: new Date(stats.newest).toISOString(),
        sizeBytes: stats.sizeBytes,
        files: stats.files,
        replaced,
      }
    }),
    (result) => (result.replaced && hooks.onReplaced ? hooks.onReplaced() : Promise.resolve())
  )
}

/**
 * The edge runtime serves any folder under `functions/` that has one of these at its root, and
 * `_shared` is such a folder: a root `index.ts` there would answer at `/functions/v1/_shared`,
 * public, with the project's service-role env, and the panel never lists it. Deeper files are fine.
 */
const SHARED_ENTRYPOINT = /^index\.(?:ts|js|mjs|tsx|jsx)$/i

function assertNoSharedEntrypoint(paths: string[], status: number): void {
  const bad = paths.find((p) => SHARED_ENTRYPOINT.test(p))
  if (bad) {
    throw new EdgeFunctionError(
      `_shared/${bad} is a function entrypoint: the runtime would serve it as a public function at /functions/v1/_shared. Put it in a subfolder or deploy it as a function`,
      status
    )
  }
}

/** Same rule as the archive reader's `claim`: case- and Unicode-form-insensitive. */
function collisionKey(rel: string): string {
  return rel.normalize('NFC').toLowerCase()
}

type ExistingKind = 'dir' | 'file' | 'link-dir' | 'link-other'

/** Everything in the existing `_shared`, classified without following links. */
async function classifyTree(root: string): Promise<Map<string, ExistingKind>> {
  const kinds = new Map<string, ExistingKind>()
  const walk = async (dir: string, prefix: string) => {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        kinds.set(rel, 'dir')
        await walk(full, rel)
      } else if (entry.isFile()) {
        kinds.set(rel, 'file')
      } else if (entry.isSymbolicLink()) {
        const isDir = await fs
          .stat(full)
          .then((s) => s.isDirectory())
          .catch(() => false)
        kinds.set(rel, isDir ? 'link-dir' : 'link-other')
      }
    }
  }
  await walk(root, '')
  return kinds
}

/**
 * Add files to the project's `_shared` folder from a `.tar.gz` (root = the folder's content).
 * `merge` (default) keeps what is already there and overwrites same-named files, because one
 * function's deploy must not delete files other functions import; `replace` starts empty.
 * The result is built in a staging folder and swapped in whole, so a failure changes nothing.
 * Symlinks already in `_shared` are not carried over; a path that would pass through one, or
 * through a plain file, or replace a directory, is refused with 409.
 */
export async function deploySharedArchive(
  slug: string,
  archive: Buffer,
  options: { replace?: boolean } & DeployHooks = {}
): Promise<DeployedShared> {
  const limits = uploadLimits()
  const files = await readArchive(archive, limits)
  if (files.length === 0) throw new EdgeFunctionError('The archive has no files; refusing to touch _shared')
  assertNoSharedEntrypoint(files.map((f) => f.path), 400)
  const mode = options.replace ? 'replace' : 'merge'
  const target = path.join(functionsDir(slug), SHARED_DIR)

  return withLiveProject(slug, () =>
    withStaging(slug, async (stage) => {
      const fresh = path.join(stage, 'new')
      const existing: Array<{ path: string; data: Buffer }> = []
      let existed = false
      const tree = await fs.lstat(target).then(
        (stat) => {
          existed = true
          return stat
        },
        (error) => {
          if (isEnoent(error)) return null
          throw error
        }
      )

      if (mode === 'merge' && tree?.isDirectory()) {
        const kinds = await classifyTree(target)
        // The archive reader refuses two names that differ only by case or Unicode form inside one
        // archive; the same rule must hold across the stored tree and the upload (every path
        // segment, so `lib/A.ts` next to `LIB/a.ts` counts), or the folder breaks on a
        // case-insensitive checkout and the next upload of it is refused.
        const stored = new Map<string, string>()
        for (const rel of kinds.keys()) stored.set(collisionKey(rel), rel)
        for (const file of files) {
          const parts = file.path.split('/')
          for (let i = 1; i <= parts.length; i++) {
            const prefix = parts.slice(0, i).join('/')
            const twin = stored.get(collisionKey(prefix))
            if (twin !== undefined && twin !== prefix) {
              throw new EdgeFunctionError(
                `_shared/${prefix} differs only by case or Unicode form from the stored _shared/${twin}`,
                409
              )
            }
          }
        }
        // A root entrypoint stored by an older upload would keep serving; make the caller replace.
        for (const rel of kinds.keys()) {
          if (SHARED_ENTRYPOINT.test(rel)) {
            throw new EdgeFunctionError(
              `_shared/${rel} is a function entrypoint (the runtime would serve /functions/v1/_shared); upload with replace to clear it`,
              409
            )
          }
        }
        for (const file of files) {
          const parts = file.path.split('/')
          for (let i = 1; i < parts.length; i++) {
            const prefix = parts.slice(0, i).join('/')
            const kind = kinds.get(prefix)
            if (kind && kind !== 'dir') {
              throw new EdgeFunctionError(`_shared/${prefix} is not a directory, so ${file.path} cannot be stored under it`, 409)
            }
          }
          const kind = kinds.get(file.path)
          if (kind === 'dir' || kind === 'link-dir') {
            throw new EdgeFunctionError(`_shared/${file.path} is a directory; refusing to replace it with a file`, 409)
          }
        }
        const uploaded = new Set(files.map((f) => f.path))
        for (const old of await walkFiles(target)) {
          if (uploaded.has(old.rel)) continue
          existing.push({ path: old.rel, data: await fs.readFile(path.join(target, ...old.rel.split('/'))) })
        }
      }

      const all = [...existing, ...files]
      const total = all.reduce((n, f) => n + f.data.length, 0)
      if (total > limits.maxBytes) {
        throw new EdgeFunctionError(`_shared would be larger than ${formatLimit(limits.maxBytes)} after this upload`, 413)
      }
      if (all.length > limits.maxFiles) {
        throw new EdgeFunctionError(`_shared would hold more than ${limits.maxFiles} files after this upload`, 413)
      }
      await writeTree(fresh, all)
      await swapIn(fresh, target, path.join(stage, 'old'))
      const stats = await treeStats(target)
      return {
        files: files.length,
        totalFiles: stats.files,
        sizeBytes: stats.sizeBytes,
        updatedAt: new Date(stats.newest).toISOString(),
        replaced: existed,
        mode,
      }
    }),
    (result) => (result.replaced && options.onReplaced ? options.onReplaced() : Promise.resolve())
  )
}

function formatLimit(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${+(bytes / 1024 / 1024).toFixed(2)} MiB` : `${+(bytes / 1024).toFixed(1)} KiB`
}

/**
 * Drop every running worker so a replaced or deleted function stops serving its old code.
 *
 * The runtime's `main` router reuses a function's worker for up to a minute (no `forceCreate`),
 * so without this a deleted function keeps answering and a redeploy keeps the old code. A new
 * function needs no restart. Best-effort: a project with the functions service off has nothing
 * to restart.
 */
export async function restartFunctionsRuntime(slug: string): Promise<boolean> {
  const container = `${slug}-edge-functions`
  const probe = `docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' -- ${container}`
  // `docker restart` STARTS a stopped container. A paused project, or one whose functions group is
  // disabled, has it stopped on purpose: only a running runtime has workers to drop.
  try {
    const { stdout } = await execAsync(probe, { timeout: 10000 })
    if (stdout.trim().split('|')[0] !== 'running') return false
  } catch {
    return false
  }
  try {
    await execAsync(`docker restart --time 5 -- ${container}`, { timeout: 60000 })
  } catch {
    return false
  }
  for (let i = 0; i < 30; i++) {
    try {
      const { stdout } = await execAsync(probe, { timeout: 10000 })
      const [status, health] = stdout.trim().split('|')
      if (status === 'running' && (health === 'healthy' || health === 'none')) return true
    } catch {
      // keep waiting
    }
    await new Promise((r) => setTimeout(r, 1000))
  }
  return true
}

export async function deleteFunction(
  slug: string,
  name: string,
  hooks: { onDeleted?: () => Promise<unknown> } = {}
): Promise<void> {
  assertFunctionName(name)
  await withLiveProject(
    slug,
    async () => {
      const dir = path.join(functionsDir(slug), name)
      try {
        await fs.access(path.join(dir, 'index.ts'))
      } catch {
        throw new EdgeFunctionError(`Function "${name}" does not exist`, 404)
      }
      await fs.rm(dir, { recursive: true, force: true })
    },
    () => (hooks.onDeleted ? hooks.onDeleted() : Promise.resolve())
  )
}

/**
 * Recent log lines from the project's edge runtime that mention this function.
 * The runtime names the function's folder when it boots a worker and when the worker logs.
 */
export function linesForFunction(log: string, name: string, limit = 50): string[] {
  const needle = new RegExp(`(^|[^a-z0-9_-])${name.replace(/[-]/g, '\\-')}([^a-z0-9_-]|$)`)
  return log
    .split('\n')
    .filter((line) => line.trim() !== '' && needle.test(line))
    .slice(-limit)
}

export async function functionLogs(slug: string, name: string, limit = 50): Promise<string[]> {
  assertFunctionName(name)
  try {
    const { stdout, stderr } = await execAsync(
      `docker logs --tail 2000 --timestamps -- ${slug}-edge-functions`,
      { timeout: 15000, maxBuffer: 8 * 1024 * 1024 }
    )
    return linesForFunction(`${stdout}\n${stderr}`, name, limit)
  } catch {
    return []
  }
}
