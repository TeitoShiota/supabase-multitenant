/**
 * Guard: the directories the panel writes project files to must be visible to the host Docker
 * daemon at the SAME absolute path.
 *
 * The panel writes each project's files under `DATA_PATH` in its own container, but runs
 * `docker compose` for the project through `docker.sock`, i.e. on the host. The bind paths in the
 * project's compose file are therefore resolved by the host daemon. When the panel container maps
 * the data directory to a different path (the old `${DATA_PATH}/core:/data/core` layout), the host
 * does not find the files the panel just wrote, Docker creates empty root-owned directories in
 * their place, and the symptoms are far away from the cause (`98-webhooks.sql: Is a directory`,
 * `password authentication failed for user "supabase_auth_admin"`, `container <proj>-db is
 * unhealthy`).
 *
 * The check asks the one question the problem is about, with no container identity involved:
 * *does the host daemon find, at the same absolute path, a file this process just wrote there?*
 *
 *  1. Write an empty random file (`wx`, 0600) into the directory.
 *  2. `POST /containers/create` with a bind `Mounts` entry whose source is that file, and an image
 *     that does not exist. The daemon validates bind sources on the host BEFORE it looks the image
 *     up: a missing source answers 400 "bind source path does not exist", a present one 404
 *     "No such image" (nothing is created). `Mounts` is used, never `Binds`: `Binds` makes the
 *     daemon create a missing host path as a root-owned directory.
 *  3. Control: a name that was never written must answer 400, otherwise the daemon does not
 *     validate the way this relies on and the answer is "unknown" (fail closed).
 *  4. Remove the file, always.
 *
 * A configuration view (the inspect answer for "my" container) cannot give that answer: the host
 * can mount or unmount a filesystem at the data directory after the container started, a component
 * below it can be a symlink that only resolves inside the container, and the container has to be
 * proven to be this one first. Nothing here reads the container id, the inspect answer for the
 * verdict, `/etc/*` files or the network namespace. The inspect answer only feeds a hint in the
 * message.
 *
 * Verdicts: `mismatch` (a probed directory is not seen), `unverified` (the daemon cannot be asked
 * or answers oddly: fail closed for compose calls, only a warning at startup), `ok`. There is no
 * permanent cache: before every compose call the compose directory is probed again.
 *
 * Not applicable (verdict `ok`): a panel that does not run in a container (its paths are host
 * paths already). `DATA_PATH_GUARD_DISABLED=1` switches the guard off for setups that know better
 * (e.g. a remote daemon with its own path mapping).
 */
import * as crypto from 'crypto'
import { existsSync, lstatSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'fs'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'

import { ENV_MODE, getDataPath, getProjectsBasePath } from './paths'

/** One entry of `Mounts` in `GET /containers/<id>/json`. Only the fields the hint reads. */
export interface InspectedMount {
  Type?: string
  Source?: string
  Destination?: string
}

export interface InspectedContainer {
  Id?: string
  Name?: string
  Mounts?: InspectedMount[]
}

/** `GET /volumes/<name>`: only the fields the bind check reads. `Options` is null for a plain volume. */
export interface InspectedVolume {
  Name?: string
  Driver?: string
  Options?: Record<string, unknown> | null
}

/** What the host daemon says about a file this process wrote into a directory. */
export type HostSees = 'yes' | 'no' | 'unknown'

type Env = Record<string, string | undefined>

/** Everything the guard touches outside itself, injectable so tests never need a real daemon. */
export interface GuardDeps {
  env: Env
  exists: (p: string) => boolean
  readFile: (p: string) => string
  /**
   * Does the host daemon find, at the same absolute path, a file this process writes into `dir`?
   * Must resolve `'unknown'` (never reject) when it cannot tell.
   */
  hostSees: (dir: string) => Promise<HostSees>
  /** Hint only: the own container's hostname (the short id by default) and its inspect answer. */
  hostname?: () => string
  inspect?: (containerId: string) => Promise<InspectedContainer>
  /**
   * The daemon's own record of a named volume (`null` when it does not exist yet; rejects when it
   * cannot be read). An existing volume WINS over the compose file: compose, run without a tty, keeps
   * the old one, so what the service mounts is what this says, not what the configuration says.
   * Optional so a test that injects deps without it asks nothing; the real deps always have it.
   */
  inspectVolume?: (name: string) => Promise<InspectedVolume | null>
}

export type GuardResult =
  | { status: 'ok'; reason: 'host-sees' | 'not-in-container' | 'disabled'; dataPath: string; message?: undefined }
  | { status: 'mismatch'; dataPath: string; message: string }
  | { status: 'unverified'; dataPath: string; message: string }

/** Raised when a compose call (or startup) must not go on. `message` is meant for the log/UI. */
export class DataPathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DataPathError'
  }
}

const HEX_ID = /^[0-9a-f]{12,64}$/
const MAX_BODY_BYTES = 4 * 1024 * 1024
/** The probe's own answers are a line of JSON; anything bigger is not the daemon we expect. */
const MAX_PROBE_BYTES = 64 * 1024
const DEFAULT_SOCKET = '/var/run/docker.sock'
/** An image name that cannot exist (`.invalid` is a reserved TLD), so the probe never creates anything. */
const PROBE_IMAGE = 'smt-data-path-probe.invalid/none:0'
const OWN_CONTAINER_FILES = new Set(['/etc/hostname', '/etc/hosts', '/etc/resolv.conf'])
const CONTAINER_DIR = /(?:^|\/)containers\/[0-9a-f]{64}\//

/** True when mountinfo shows Docker's per-container files, i.e. this process runs in a container. */
function hasContainerFiles(mountinfo: string): boolean {
  return mountinfo.split('\n').some((line) => {
    const fields = line.split(' ')
    return OWN_CONTAINER_FILES.has(fields[4] ?? '') && CONTAINER_DIR.test(fields[3] ?? '')
  })
}

/** Absolute, normalised, no trailing slash. */
function norm(p: string): string {
  return path.posix.normalize(p).replace(/(.)\/+$/, '$1')
}

/**
 * True when `child` is `dir` itself or below it. One owner for every "at or below" decision: it
 * compares whole path segments of the resolved paths, so `data..x` is not below `data` and a child
 * named `..x` is below its parent. A `..` segment is resolved first, never read as a name.
 */
export function isAtOrBelow(child: string, dir: string): boolean {
  const c = path.posix.resolve('/', child)
  const d = path.posix.resolve('/', dir)
  if (d === '/') return true
  return c === d || c.startsWith(`${d}/`)
}

const isUnder = isAtOrBelow

const octal = (f: string) => f.replace(/\\([0-7]{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8)))

/**
 * Every mount point in a `/proc/self/mountinfo` text (field 5, octal escapes decoded, normalised,
 * absolute only). Lines that are not mountinfo lines are skipped. The compose bind check uses it
 * to find what the panel itself mounted below a bind source.
 */
export function ownMountPoints(mountinfo: string): string[] {
  const points: string[] = []
  for (const line of mountinfo.split('\n')) {
    const sep = line.indexOf(' - ')
    if (sep < 0) continue
    const field = line.slice(0, sep).split(' ')[4]
    if (!field) continue
    const point = norm(octal(field))
    if (path.posix.isAbsolute(point)) points.push(point)
  }
  return points
}

/** Where this process has `dir` from, read off its own mountinfo. A hint, never a verdict. */
function mountinfoHint(mountinfo: string, dir: string): string | null {
  let best: { point: string; root: string; fstype: string; source: string } | null = null
  for (const line of mountinfo.split('\n')) {
    const sep = line.indexOf(' - ')
    if (sep < 0) continue
    const before = line.slice(0, sep).split(' ')
    const after = line.slice(sep + 3).split(' ')
    if (!before[4]) continue
    const point = norm(octal(before[4]))
    if (!isUnder(dir, point) || point === '/') continue
    if (!best || point.length > best.point.length) {
      best = { point, root: octal(before[3] ?? '/'), fstype: after[0] ?? '?', source: after[1] ?? '?' }
    }
  }
  if (!best) return `inside the container, ${dir} lies in the container's own filesystem (no mount covers it)`
  return `inside the container, ${dir} comes from the ${best.fstype} mount at ${best.point} (source ${best.source}, path ${best.root} on it)`
}

/** Best effort, from the daemon: the bind that covers `dir` in the own container's inspect answer. */
async function inspectHint(deps: GuardDeps, dir: string): Promise<string | null> {
  try {
    const id = deps.hostname?.()
    if (!id || !HEX_ID.test(id) || !deps.inspect) return null
    const mounts = (await deps.inspect(id)).Mounts ?? []
    let best: InspectedMount | null = null
    for (const m of mounts) {
      if (typeof m?.Destination !== 'string' || typeof m?.Source !== 'string') continue
      const dest = norm(m.Destination)
      if (isUnder(dir, dest) && (!best || dest.length > norm(best.Destination as string).length)) best = m
    }
    return best
      ? `the daemon lists the mount ${String(best.Source)} -> ${String(best.Destination)} for this container`
      : 'the daemon lists no mount of this container that covers it'
  } catch {
    return null
  }
}

/** The directories the panel really writes to: the data root and the projects base (production), or the projects base. */
export function probeDirs(env: Env): string[] {
  const dirs: string[] = []
  if ((env[ENV_MODE] || 'development') === 'production') dirs.push(norm(getDataPath(env)))
  dirs.push(norm(getProjectsBasePath(env)))
  return [...new Set(dirs)]
}

/**
 * Probes `dirs` (default: where the panel writes) and decides. Pure apart from the injected deps.
 * A `dir` that is not absolute is a mismatch: compose would resolve it against the host's cwd.
 */
export async function checkDataPath(deps: GuardDeps, dirs?: string[]): Promise<GuardResult> {
  const env = deps.env
  const production = (env[ENV_MODE] || 'development') === 'production'
  const dataPath = norm(getDataPath(env))

  if (env.DATA_PATH_GUARD_DISABLED === '1' || env.DATA_PATH_GUARD_DISABLED === 'true') {
    return { status: 'ok', reason: 'disabled', dataPath }
  }

  let mountinfo = ''
  try {
    mountinfo = deps.readFile('/proc/self/mountinfo')
  } catch {
    // no /proc (not Linux): the .dockerenv test below still decides
  }
  const inContainer = deps.exists('/.dockerenv') || deps.exists('/run/.containerenv') || hasContainerFiles(mountinfo)
  if (!inContainer) return { status: 'ok', reason: 'not-in-container', dataPath }

  const advice =
    `Project files are written here but \`docker compose\` runs on the host, so the data directory must be ` +
    `bind-mounted at the identical path inside and outside the container ` +
    `(\`-v ${dataPath}:${dataPath}\`, \`DATA_PATH=${dataPath}\`).`
  const mismatch = (detail: string, hints: Array<string | null> = []): GuardResult => {
    const hint = hints.filter((h): h is string => Boolean(h)).join('; ')
    return {
      status: 'mismatch',
      dataPath,
      message: `DATA_PATH ${dataPath} is not visible to the host Docker daemon at the same path: ${detail}. ${hint ? `Hint: ${hint}. ` : ''}${advice}`,
    }
  }

  if (production && !path.posix.isAbsolute(dataPath)) {
    return mismatch(`it is not an absolute path, so compose would resolve it against the host's working directory (set an absolute DATA_PATH)`)
  }

  const wanted = (dirs ?? probeDirs(env)).map((d) => (path.posix.isAbsolute(d) ? norm(d) : d))
  const relative = wanted.find((d) => !path.posix.isAbsolute(d))
  if (relative !== undefined) {
    return mismatch(`${JSON.stringify(relative)} is not an absolute path, so compose would resolve it against the host's working directory`)
  }

  const seen: Array<[string, HostSees]> = []
  for (const dir of wanted) {
    let answer: HostSees
    try {
      answer = await deps.hostSees(dir)
    } catch {
      answer = 'unknown'
    }
    seen.push([dir, answer === 'yes' || answer === 'no' ? answer : 'unknown'])
  }

  const no = seen.find(([, a]) => a === 'no')
  if (no) {
    const dir = no[0]
    return mismatch(`the panel wrote a file into ${dir}, but the host daemon finds no file at ${dir}`, [
      mountinfoHint(mountinfo, dir),
      await inspectHint(deps, dir),
    ])
  }
  const unknown = seen.find(([, a]) => a === 'unknown')
  if (unknown) {
    return {
      status: 'unverified',
      dataPath,
      message: `could not verify that ${unknown[0]} is visible to the host Docker daemon at the same path (is the Docker socket mounted and reachable?)`,
    }
  }
  return { status: 'ok', reason: 'host-sees', dataPath }
}

export interface DockerInspectOptions {
  socketPath?: string
  /** Value of `DOCKER_HOST`; only `unix://` is supported. */
  dockerHost?: string
  timeoutMs?: number
}

interface DockerAnswer {
  status: number
  body: string
}

/** One request over the docker unix socket, with a size cap and a timeout. Rejects on transport errors. */
function dockerRequest(
  options: DockerInspectOptions,
  method: 'GET' | 'POST' | 'DELETE',
  apiPath: string,
  payload: object | null,
  maxBytes: number
): Promise<DockerAnswer> {
  return new Promise<DockerAnswer>((resolve, reject) => {
    let socketPath = options.socketPath
    if (!socketPath) {
      const host = options.dockerHost
      if (host && !host.startsWith('unix://')) {
        return reject(new Error(`DOCKER_HOST ${host.split('@').pop()} is not a unix socket; the guard can only ask over a unix socket`))
      }
      socketPath = host ? host.slice('unix://'.length) : DEFAULT_SOCKET
    }
    const timeoutMs = options.timeoutMs ?? 5000
    const body = payload === null ? null : JSON.stringify(payload)
    const headers: http.OutgoingHttpHeaders = body === null ? {} : { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
    const req = http.request({ socketPath, path: apiPath, method, timeout: timeoutMs, headers }, (res) => {
      const chunks: Buffer[] = []
      let size = 0
      res.on('data', (c: Buffer) => {
        size += c.length
        if (size > maxBytes) {
          reject(new Error('Docker API answer too large'))
          req.destroy()
          return
        }
        chunks.push(c)
      })
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      res.on('error', reject)
    })
    req.on('timeout', () => {
      reject(new Error(`Docker API timed out after ${timeoutMs} ms`))
      req.destroy()
    })
    req.on('error', reject)
    req.end(body ?? undefined)
  })
}

/** `GET /containers/<id>/json`, for the hint in a mismatch message. */
export function dockerInspect(options: DockerInspectOptions = {}): (id: string) => Promise<InspectedContainer> {
  return async (id) => {
    if (!HEX_ID.test(id)) throw new Error('refusing to inspect: not a container id')
    const r = await dockerRequest(options, 'GET', `/containers/${id}/json`, null, MAX_BODY_BYTES)
    if (r.status !== 200) throw new Error(`Docker API answered ${r.status} for container ${id.slice(0, 12)}`)
    try {
      return JSON.parse(r.body) as InspectedContainer
    } catch {
      throw new Error('Docker API answer is not JSON')
    }
  }
}

/** Volume names Docker accepts; anything else is never put into a URL. */
const VOLUME_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$/

/** `GET /volumes/<name>`: `null` when the volume does not exist, a rejection when the answer cannot be trusted. */
export function dockerVolumeInspect(options: DockerInspectOptions = {}): (name: string) => Promise<InspectedVolume | null> {
  return async (name) => {
    if (!VOLUME_NAME.test(name)) throw new Error('refusing to inspect: not a volume name')
    const r = await dockerRequest(options, 'GET', `/volumes/${encodeURIComponent(name)}`, null, MAX_BODY_BYTES)
    if (r.status === 404) return null
    if (r.status !== 200) throw new Error(`Docker API answered ${r.status} for volume ${name}`)
    let parsed: unknown
    try {
      parsed = JSON.parse(r.body)
    } catch {
      throw new Error('Docker API answer is not JSON')
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('Docker API answer is not a volume')
    return parsed as InspectedVolume
  }
}

/** Asks the daemon to create a container that binds `source`, with an image that does not exist. */
async function classifyBindSource(options: DockerInspectOptions, source: string): Promise<HostSees> {
  let r: DockerAnswer
  try {
    r = await dockerRequest(
      options,
      'POST',
      '/containers/create',
      { Image: PROBE_IMAGE, NetworkDisabled: true, HostConfig: { Mounts: [{ Type: 'bind', Source: source, Target: '/smt-probe', ReadOnly: true }] } },
      MAX_PROBE_BYTES
    )
  } catch {
    return 'unknown'
  }
  if (r.status === 400 && /bind source path does not exist/i.test(r.body)) return 'no'
  if (r.status === 404 && /no such image/i.test(r.body)) return 'yes'
  if (r.status === 201) {
    // Only possible when someone tagged our reserved image name. Do not leave the container behind.
    try {
      const id = (JSON.parse(r.body) as { Id?: string }).Id
      if (typeof id === 'string' && HEX_ID.test(id)) await dockerRequest(options, 'DELETE', `/containers/${id}?force=1`, null, MAX_PROBE_BYTES)
    } catch {
      // best effort: the verdict below is still right
    }
    return 'yes'
  }
  return 'unknown'
}

/**
 * The first component of `p` (from the root down) that is a symbolic link the panel cannot follow to
 * its end, or null. Such a link is not "a path that does not exist yet": the HOST follows the link
 * text on its own filesystem and binds whatever it has there, so nothing the panel sees about it
 * (not even its nearest existing ancestor) is evidence. Covers the path itself, an ancestor, and any
 * hop of a chain (a chain that dangles anywhere makes its first link fail to resolve).
 */
export function unresolvableLink(p: string): string | null {
  const abs = path.posix.resolve(p)
  let current = ''
  for (const part of abs.split('/').filter(Boolean)) {
    current = `${current}/${part}`
    let link: boolean
    try {
      link = lstatSync(current).isSymbolicLink()
    } catch {
      // does not exist at all: nothing below it exists either, so no link can lie below it
      return null
    }
    if (!link) continue
    try {
      statSync(current)
    } catch {
      return current
    }
  }
  return null
}

/** `dir`, or its nearest existing ancestor directory: a directory that is not created yet cannot be a stale mount. */
export function existingDir(dir: string): string | null {
  let d = path.posix.resolve(dir)
  // a dangling link in the way is not a missing directory (see unresolvableLink): cannot be verified
  if (unresolvableLink(d) !== null) return null
  for (;;) {
    try {
      if (statSync(d).isDirectory()) return d
      // an existing non-directory in the way: nothing can be written below it
      return null
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== 'ENOENT') return null
    }
    const parent = path.posix.dirname(d)
    if (parent === d) return null
    d = parent
  }
}

/**
 * The real `hostSees`: write a random file into the directory, ask the host daemon whether it finds
 * that file at the same path (see the module comment), always remove the file. Never rejects.
 */
export function dockerHostSees(options: DockerInspectOptions = {}): (dir: string) => Promise<HostSees> {
  return async (dir) => {
    const target = existingDir(dir)
    if (!target) return 'unknown'
    const name = () => path.posix.join(target, `.smt-guard-${crypto.randomBytes(16).toString('hex')}`)
    const file = name()
    try {
      writeFileSync(file, '', { mode: 0o600, flag: 'wx' })
    } catch {
      return 'unknown'
    }
    try {
      // Control: a name that was never written must be refused with 400, or the answer means nothing.
      if ((await classifyBindSource(options, name())) !== 'no') return 'unknown'
      return await classifyBindSource(options, file)
    } catch {
      return 'unknown'
    } finally {
      try {
        unlinkSync(file)
      } catch {
        // already gone
      }
    }
  }
}

export function realDeps(): GuardDeps {
  const docker = { dockerHost: process.env.DOCKER_HOST }
  return {
    inspectVolume: dockerVolumeInspect(docker),
    env: process.env,
    exists: existsSync,
    readFile: (p) => readFileSync(p, 'utf8'),
    hostSees: dockerHostSees(docker),
    hostname: () => os.hostname(),
    inspect: dockerInspect(docker),
  }
}

/**
 * Before any compose call: probes the compose directory `dir` (default: the directories the panel
 * writes to) and resolves when the host daemon sees it at the same path; throws
 * {@link DataPathError} when it does not OR cannot be verified (fail closed: a compose run on an
 * unverifiable path is exactly the silent-corruption case). Nothing is cached: the host can change
 * its mounts under a running container.
 */
export async function assertDataPath(deps: GuardDeps = realDeps(), dir?: string): Promise<GuardResult> {
  return assertDataPathDirs(dir === undefined ? undefined : [dir], deps)
}

/**
 * {@link assertDataPath} for several directories at once (the bind sources of a compose file): the
 * first one the host does not see refuses the call, any it cannot verify refuses it too.
 */
export async function assertDataPathDirs(dirs: string[] | undefined, deps: GuardDeps = realDeps()): Promise<GuardResult> {
  const result = await checkDataPath(deps, dirs)
  if (result.status === 'ok') return result
  throw new DataPathError(result.message)
}

/**
 * At boot: throws {@link DataPathError} on a proven mismatch in production so the panel refuses to
 * run. In any other mode a mismatch only warns (compose calls stay blocked either way). When the
 * daemon cannot be asked yet (restarting, socket not ready) it only warns: the panel must not
 * crash-loop on a transient docker outage, and {@link assertDataPath} still blocks every compose call.
 */
export async function verifyDataPathAtStartup(deps: GuardDeps = realDeps(), warn: (message: string) => void = console.warn): Promise<void> {
  const result = await checkDataPath(deps)
  if (result.status === 'mismatch') {
    if ((deps.env[ENV_MODE] || 'development') === 'production') throw new DataPathError(result.message)
    warn(`[data-path-guard] ${result.message}; compose calls stay blocked until it is fixed`)
    return
  }
  if (result.status === 'unverified') {
    warn(`[data-path-guard] ${result.message}; compose calls stay blocked until it can be verified`)
  }
}
