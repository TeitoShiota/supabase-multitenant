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
 *  - top-level `volumes.*` with `driver_opts` `o: bind` and a `device`: probed, same rule.
 *  - top-level `configs.*.file` and `secrets.*.file`: probed (compose bind-mounts them).
 *  - `type: volume` (named), `tmpfs`, anonymous volumes: not host paths, nothing to probe.
 *  - `env_file`, `build.context`, `include`/`extends`: read by the compose client inside this
 *    container, not resolved by the daemon, so no path to compare.
 *  - a bind source OUTSIDE the data directories (the data root, the projects base and the compose
 *    directory): not probed. It is a host path the operator chose (e.g. a socket); the panel does
 *    not write there, so there is no file of ours the host could be asked about.
 */
import { execFile } from 'node:child_process'
import { statSync } from 'node:fs'
import * as path from 'node:path'
import { promisify } from 'node:util'

import { assertDataPathDirs, DataPathError, probeDirs, type GuardDeps } from './data-path-guard'

const execFileAsync = promisify(execFile)

/** More distinct directories than any real project has (about a dozen): refuse rather than probe forever. */
export const MAX_BIND_DIRS = 64

/** Runs `docker compose config --format json` for a project and returns its stdout. */
export type ComposeConfigRunner = (dockerDir: string, env: NodeJS.ProcessEnv) => Promise<string>

export const dockerComposeConfig: ComposeConfigRunner = async (dockerDir, env) => {
  const run = async (args: string[]) =>
    (await execFileAsync('docker', ['compose', ...args, 'config', '--format', 'json'], { cwd: dockerDir, env, timeout: 30000, maxBuffer: 16 * 1024 * 1024 })).stdout
  try {
    // `--profile '*'`: every service, so a profile-gated one is covered too. argv, never a shell.
    return await run(['--profile', '*'])
  } catch {
    // A compose release that does not know the wildcard must not turn the check off: ask without it.
    return await run([])
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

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
      if (typeof o === 'string' && o.split(',').map((s) => s.trim()).includes('bind') && typeof device === 'string') found.add(device)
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

const inside = (p: string, root: string): boolean => {
  const rel = path.posix.relative(root, p)
  return rel === '' || (!rel.startsWith('..') && !path.posix.isAbsolute(rel))
}

/** The directory to ask the host about for one bind source: itself, or its parent when it is not a directory. */
function dirToProbe(source: string): string {
  try {
    if (!statSync(source).isDirectory()) return path.posix.dirname(source)
  } catch {
    // does not exist (yet), or dangling: the guard walks up to the nearest existing ancestor
  }
  return source
}

/**
 * The distinct directories to probe for these sources. A relative source (never produced by
 * `compose config`) is kept as it is, so the guard refuses it. Sources outside `roots` are skipped.
 */
export function bindDirsToProbe(sources: string[], roots: string[]): string[] {
  const dirs = new Set<string>()
  const normRoots = roots.map((r) => path.posix.resolve(r))
  for (const source of sources) {
    if (!path.posix.isAbsolute(source)) {
      dirs.add(source)
      continue
    }
    const resolved = path.posix.resolve(source)
    if (!normRoots.some((root) => inside(resolved, root))) continue
    dirs.add(path.posix.resolve(dirToProbe(resolved)))
  }
  return [...dirs]
}

export interface ComposeBindDeps {
  run?: ComposeConfigRunner
  guard?: GuardDeps
  warn?: (message: string) => void
}

/**
 * Refuses (throws {@link DataPathError}) when the host does not see, at the same path, the
 * directory of any bind source of the project's compose file. When the configuration cannot be
 * resolved at all (broken YAML, a missing required variable) nothing is probed here: the real
 * compose command would stop on the same error before binding anything, and a refusal would only
 * block cleanup of a project that never started.
 */
export async function assertComposeBinds(dockerDir: string, env: NodeJS.ProcessEnv, deps: ComposeBindDeps = {}): Promise<void> {
  const run = deps.run ?? dockerComposeConfig
  const warn = deps.warn ?? console.warn
  let config: unknown
  try {
    config = JSON.parse(await run(dockerDir, env))
  } catch (error) {
    warn(`[data-path-guard] could not resolve the compose file in ${dockerDir}, only the directory itself was checked: ${error instanceof Error ? error.message.split('\n')[0] : String(error)}`)
    return
  }
  const guardEnv = deps.guard?.env ?? process.env
  const dirs = bindDirsToProbe(bindSourcesFromConfig(config), [...probeDirs(guardEnv), dockerDir])
  if (dirs.length === 0) return
  if (dirs.length > MAX_BIND_DIRS) {
    throw new DataPathError(`the compose file in ${dockerDir} binds ${dirs.length} distinct directories (more than ${MAX_BIND_DIRS}); refusing to run it unchecked`)
  }
  await assertDataPathDirs(dirs, deps.guard)
}
