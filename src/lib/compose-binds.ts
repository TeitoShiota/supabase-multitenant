/**
 * The bind sources a project's compose file makes the HOST daemon resolve.
 *
 * Probing the compose directory is not enough: the template binds files and directories *below* it
 * (`./volumes/db/*.sql`, `./volumes/db/data`, `./volumes/storage`, ...), and anything that makes one
 * of those look different to the host than to the panel passes a probe of the parent: a different
 * bind or a tmpfs at `<dir>/volumes`, a symlink that only resolves inside the container, a host
 * mount that appeared after the panel started. Compose then binds a source the host does not have,
 * Docker creates a root-owned directory in its place and the symptom is `98-webhooks.sql: Is a
 * directory` far from the cause.
 *
 * So before a compose call the guard also probes the directory of every bind source, taken from the
 * resolved configuration (`docker compose config --format json`: the same parser and interpolation
 * the real command uses, relative paths already made absolute).
 *
 * Coverage inventory (what the host daemon resolves on its own filesystem, and what is probed):
 *  - `services.*.volumes` with `type: bind`: probed (the source, or its parent when it is a file,
 *    or the nearest existing ancestor when it does not exist yet: Docker would create it).
 *  - top-level `volumes.*` with `driver_opts` `o` holding a `bind` or `rbind` token and a `device`:
 *    probed, same rule (a relative device is refused: the daemon resolves it against its own cwd).
 *  - top-level `configs.*.file` and `secrets.*.file`: probed (compose bind-mounts them).
 *  - `type: volume` (named), `tmpfs`, anonymous volumes: not host paths, nothing to probe.
 *  - `env_file`, `build.context`, `include`/`extends`: read by the compose client inside this
 *    container, not resolved by the daemon, so no path to compare.
 *  - a bind source OUTSIDE the data directories (the data root, the projects base and the compose
 *    directory): not probed. It is a host path the operator chose (e.g. a socket); the panel does
 *    not write there, so there is no file of ours the host could be asked about.
 */
import { execFile } from 'node:child_process'
import { existsSync, lstatSync, readFileSync, readlinkSync, realpathSync, statSync } from 'node:fs'
import * as path from 'node:path'
import { promisify } from 'node:util'

import { assertDataPathDirs, DataPathError, isAtOrBelow, ownMountPoints, probeDirs, unresolvableLink, type GuardDeps } from './data-path-guard'

const execFileAsync = promisify(execFile)

/** More distinct directories than any real project has (about a dozen): refuse rather than probe forever. */
export const MAX_BIND_DIRS = 64

/** Runs `docker compose config --format json` for a project and returns its stdout. */
export type ComposeConfigRunner = (dockerDir: string, env: NodeJS.ProcessEnv, exec?: ComposeExec) => Promise<string>

/** The process runner, injectable for tests. */
export type ComposeExec = (file: string, args: string[], options: { cwd: string; env: NodeJS.ProcessEnv; timeout: number; maxBuffer: number }) => Promise<{ stdout: string }>

export const dockerComposeConfig: ComposeConfigRunner = async (dockerDir, env, exec = execFileAsync as unknown as ComposeExec) => {
  const run = async (args: string[]) =>
    (await exec('docker', ['compose', ...args, 'config', '--format', 'json'], { cwd: dockerDir, env, timeout: 30000, maxBuffer: 16 * 1024 * 1024 })).stdout
  try {
    // `--profile '*'`: every service, so a profile-gated one is covered too. argv, never a shell.
    return await run(['--profile', '*'])
  } catch (error) {
    // Only a compose release that rejects the flag (exit 1) is asked again without it. A timeout, a
    // kill or a full buffer is not an answer about the flag: the error goes up and the caller refuses.
    if (!composeRejectedFile(error)) throw error
    return await run([])
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Mount options with which the local volume driver bind-mounts `device` from the host: `bind`
 * (MS_BIND) and `rbind` (MS_BIND|MS_REC). Tokens are trimmed, so a spelling the daemon rejects
 * is probed too (extra probing is safe; a missed bind source is not).
 */
const BIND_FLAGS: ReadonlySet<string> = new Set(['bind', 'rbind'])

/** Every host path the resolved configuration asks the daemon to bind. Pure. */
export function bindSourcesFromConfig(config: unknown): string[] {
  const found = new Set<string>()
  if (!isRecord(config)) return []

  if (isRecord(config.services)) {
    for (const service of Object.values(config.services)) {
      if (!isRecord(service) || !Array.isArray(service.volumes)) continue
      for (const volume of service.volumes) {
        if (isRecord(volume) && volume.type === 'bind' && typeof volume.source === 'string') found.add(volume.source)
      }
    }
  }

  if (isRecord(config.volumes)) {
    for (const volume of Object.values(config.volumes)) {
      if (!isRecord(volume) || !isRecord(volume.driver_opts)) continue
      const { o, device } = volume.driver_opts
      if (typeof o === 'string' && o.split(',').some((s) => BIND_FLAGS.has(s.trim())) && typeof device === 'string') found.add(device)
    }
  }

  for (const key of ['configs', 'secrets'] as const) {
    const group = config[key]
    if (!isRecord(group)) continue
    for (const item of Object.values(group)) {
      if (isRecord(item) && typeof item.file === 'string') found.add(item.file)
    }
  }
  return [...found]
}

const inside = isAtOrBelow

/** Realpath of `p`; for a path that does not exist (yet) the realpath of its nearest existing ancestor plus the rest. */
function realOf(p: string): string {
  const rest: string[] = []
  let current = p
  for (;;) {
    try {
      return path.posix.join(realpathSync(current), ...rest.reverse())
    } catch (e) {
      const code = (e as NodeJS.ErrnoException)?.code
      const parent = path.posix.dirname(current)
      if (code !== 'ENOENT' || parent === current) return p
      rest.push(path.posix.basename(current))
      current = parent
    }
  }
}

/** `roots` plus the panel's realpath of each (when it resolves): the physical names compose reports. */
export function withResolvedForms(roots: string[]): string[] {
  const out = new Set(roots)
  for (const root of roots) {
    try {
      out.add(realpathSync(root))
    } catch {
      // does not resolve here: only its lexical name can be matched
    }
  }
  return [...out]
}

/** A loop or a chain over the kernel's limit (ELOOP): no resolution exists, here or on the host. */
const tooManyLinks = (p: string): boolean => {
  try {
    statSync(p)
    return false
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code === 'ELOOP'
  }
}

const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

export interface BindPlan {
  /** Directories to ask the host about. Relative sources are kept as they are, so the guard refuses them. */
  dirs: string[]
  /** Sources that cannot be proven at all (a file the panel mounted over): the call must be refused. */
  refusals: string[]
}

/**
 * What to check for these bind sources. `ownMounts` are the mount points of this container
 * (`/proc/self/mountinfo`). A source is looked at where it REALLY is (symlinks resolved, as the
 * kernel does), because the panel and the host resolve a link on their own filesystems:
 *  - a directory source: that directory, plus every own mount below it (compose binds the whole
 *    tree, so a mount the host does not share hides files from the service). A FILE mounted below
 *    it cannot be probed: refused.
 *  - a file source: its directory, and a refusal when the panel mounted something over the file
 *    itself (the host would bind a different file).
 *  - a source outside `roots` is the operator's host path: skipped. A source inside `roots` that
 *    resolves outside them is probed where it resolves.
 */
export function planBindChecks(sources: string[], roots: string[], ownMounts: string[]): BindPlan {
  const dirs = new Set<string>()
  const refusals: string[] = []
  const normRoots = roots.map((r) => path.posix.resolve(r))
  for (const source of sources) {
    if (!path.posix.isAbsolute(source)) {
      dirs.add(source)
      continue
    }
    const lexical = path.posix.resolve(source)
    if (!normRoots.some((root) => inside(lexical, root))) continue
    if (tooManyLinks(lexical)) {
      refusals.push(`${lexical} (too many symbolic links: the host cannot resolve it either)`)
      continue
    }
    // A link that dangles in the panel is not a source that is "missing, Docker creates it": the host
    // follows the link text and binds whatever it has there. Nothing the panel sees proves that.
    const dangling = unresolvableLink(lexical)
    if (dangling !== null) {
      refusals.push(`${lexical} (${dangling === lexical ? 'it is' : `${dangling} is`} a symbolic link that does not resolve in the panel; the host would follow it on its own filesystem)`)
      continue
    }
    const real = realOf(lexical)
    if (!isDir(real) && existsSync(real)) {
      // a file (or socket, ...): its directory, and nothing of ours may be mounted on it
      if (ownMounts.some((m) => m === real || m === lexical)) refusals.push(`${lexical} (the panel has its own mount on this file)`)
      const chain = fileChainDirs(lexical)
      refusals.push(...chain.refusals)
      for (const d of chain.dirs) dirs.add(path.posix.resolve(d))
      dirs.add(path.posix.dirname(real))
      continue
    }
    // The panel's realpath is not evidence of what the HOST binds: the host follows the link text on
    // its own filesystem. So the lexical source is probed (written and asked about by that very
    // path), and the panel's resolved location as well.
    dirs.add(lexical)
    dirs.add(real)
    for (const mount of ownMounts) {
      if (mount === real || !inside(mount, real)) continue
      if (!isDir(mount)) {
        refusals.push(`${mount} (a file the panel mounted below the bind source ${lexical})`)
        continue
      }
      dirs.add(mount)
      dirs.add(path.posix.join(lexical, path.posix.relative(real, mount)))
    }
  }
  return { dirs: [...dirs], refusals }
}

const MAX_LINK_HOPS = 40

/**
 * The directories to probe so that the HOST reaches the same file as the panel for a file source.
 * The host walks the link TEXT hop by hop on its own filesystem, so the probe goes through the
 * lexical path: the directory of the source as written, then, for every symlink the file itself is,
 * the directory of the hop its text names. A probe of a directory by its lexical path proves every
 * component of it (the file is written through it here and asked about through it there).
 * Link text the host could resolve differently from here (`..` after a path component) cannot be
 * proven and is refused.
 */
function fileChainDirs(lexical: string): { dirs: string[]; refusals: string[] } {
  const dirs: string[] = []
  const refusals: string[] = []
  let current = lexical
  for (let hops = 0; ; hops++) {
    dirs.push(path.posix.dirname(current))
    let text: string
    try {
      if (!lstatSync(current).isSymbolicLink()) return { dirs, refusals }
      text = readlinkSync(current)
    } catch {
      return { dirs, refusals }
    }
    if (hops >= MAX_LINK_HOPS) {
      refusals.push(`${lexical} (more than ${MAX_LINK_HOPS} symbolic links in a chain)`)
      return { dirs, refusals }
    }
    const parts = text.split('/').filter((c) => c !== '' && c !== '.')
    const lead = parts.findIndex((c) => c !== '..')
    const leading = lead === -1 ? parts.length : lead
    const rest = parts.slice(leading)
    if (rest.includes('..')) {
      refusals.push(`${current} (link text ${JSON.stringify(text)} goes through a parent directory after a path component)`)
      return { dirs, refusals }
    }
    if (text.startsWith('/')) {
      current = path.posix.join('/', ...rest)
    } else {
      // A leading `..` pops the physical parent: the probe of the link's directory already proved that
      // the host sees that very directory, so its parent is the same one too.
      let base = path.posix.dirname(current)
      if (leading > 0) {
        // The host resolves `..` on its own filesystem from the directory it reached. The lexical parent
        // and the panel's physical parent are the same directory only when no link or mount on the way
        // makes them differ; where they differ it cannot be proven, so refuse.
        let lexicalBase = base
        base = realOf(base)
        for (let i = 0; i < leading; i++) {
          lexicalBase = path.posix.dirname(lexicalBase)
          base = path.posix.dirname(base)
        }
        if (lexicalBase !== base) {
          refusals.push(`${current} (link text ${JSON.stringify(text)} climbs out of a directory whose lexical parent (${lexicalBase}) differs from its physical place here (${base}); the host may resolve it elsewhere)`)
          return { dirs, refusals }
        }
      }
      current = path.posix.join(base, ...rest)
    }
    if (rest.length === 0) {
      // the link names a directory: probing it by that name is the proof
      dirs.push(current)
      return { dirs, refusals }
    }
  }
}

/**
 * The distinct directories to probe for these sources (no own mounts considered). A relative
 * source (never produced by `compose config`) is kept as it is, so the guard refuses it.
 */
export function bindDirsToProbe(sources: string[], roots: string[]): string[] {
  return planBindChecks(sources, roots, []).dirs
}

export interface ComposeBindDeps {
  run?: ComposeConfigRunner
  guard?: GuardDeps
  warn?: (message: string) => void
}

/** True when compose itself rejected the project (invalid YAML, a missing required variable): it exits 1 and binds nothing. */
const composeRejectedFile = (error: unknown): boolean => {
  const e = error as { code?: unknown; killed?: unknown; signal?: unknown } | null
  return !!e && e.code === 1 && !e.killed && !e.signal
}

/**
 * Refuses (throws {@link DataPathError}) when the host does not see, at the same path, what any
 * bind source of the project's compose file points at (see {@link planBindChecks}).
 *
 * Only when compose itself rejects the file (exit code 1: broken YAML, a missing required variable)
 * is nothing probed here and a warning logged: the real compose command stops on the same error
 * before binding anything, and a refusal would only block cleanup of a project that never started.
 * Every other way of not getting the configuration (timeout, kill, output over the buffer, docker
 * missing, output that is not a JSON object) refuses: the real command might well run.
 */
export async function assertComposeBinds(dockerDir: string, env: NodeJS.ProcessEnv, deps: ComposeBindDeps = {}): Promise<void> {
  const run = deps.run ?? dockerComposeConfig
  const warn = deps.warn ?? console.warn
  let stdout: string
  try {
    stdout = await run(dockerDir, env)
  } catch (error) {
    const first = error instanceof Error ? error.message.split('\n')[0] : String(error)
    if (composeRejectedFile(error)) {
      warn(`[data-path-guard] compose rejects the file in ${dockerDir}, only the directory itself was checked: ${first}`)
      return
    }
    throw new DataPathError(`could not resolve the compose configuration in ${dockerDir} to check its bind sources (${first}); refusing to run it unchecked`)
  }
  let config: unknown
  try {
    config = JSON.parse(stdout)
  } catch {
    config = null
  }
  if (!isRecord(config)) {
    throw new DataPathError(`the compose configuration of ${dockerDir} is not a JSON object; refusing to run it unchecked`)
  }
  const guardEnv = deps.guard?.env ?? process.env
  // Compose reports `./x` sources by the panel's PHYSICAL path (its working directory has no lexical
  // name: the panel's PWD is /app), while the roots are named lexically. A symlinked projects dir, slug
  // dir or DATA_PATH on another disk would otherwise put every source outside the roots, and the whole
  // check would skip it as "the operator's host path". So each root counts under both of its names.
  const roots = withResolvedForms([...probeDirs(guardEnv), dockerDir])
  const sources = bindSourcesFromConfig(config)
  let ownMounts: string[] = []
  if (sources.length > 0) {
    try {
      ownMounts = ownMountPoints((deps.guard?.readFile ?? ((p: string) => readFileSync(p, 'utf8')))('/proc/self/mountinfo'))
    } catch {
      throw new DataPathError(`could not read this container's mount table (/proc/self/mountinfo) to check the bind sources of ${dockerDir}; refusing to run it unchecked`)
    }
  }
  const { dirs, refusals } = planBindChecks(sources, roots, ownMounts)
  if (refusals.length > 0) {
    throw new DataPathError(
      `the host cannot be shown to see the same files as this container for the bind sources of ${dockerDir}: ${refusals.slice(0, 5).join('; ')}. ` +
        `Mount the data directory as one same-path bind and nothing inside it.`
    )
  }
  if (dirs.length === 0) return
  if (dirs.length > MAX_BIND_DIRS) {
    throw new DataPathError(`the compose file in ${dockerDir} binds ${dirs.length} distinct directories (more than ${MAX_BIND_DIRS}); refusing to run it unchecked`)
  }
  await assertDataPathDirs(dirs, deps.guard)
}
