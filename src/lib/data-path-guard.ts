/**
 * Guard: the panel's data directory must be visible to the host Docker daemon at the SAME path.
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
 * This module asks the daemon how the panel's own container is mounted and refuses to go on when
 * `DATA_PATH` is not bind-mounted at the identical path.
 *
 * Not applicable (verdict `ok`): development mode, and a panel that does not run in a container
 * (its paths are host paths already). `DATA_PATH_GUARD_DISABLED=1` switches the guard off for
 * setups that know better (e.g. a remote daemon with its own path mapping).
 */
import * as crypto from 'crypto'
import { existsSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from 'fs'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'

import { ENV_MODE, getDataPath } from './paths'

/** One entry of `Mounts` in `GET /containers/<id>/json`. Only the fields the guard reads. */
export interface InspectedMount {
  Type?: string
  Source?: string
  Destination?: string
  Name?: string
  RW?: boolean
}

export interface InspectedContainer {
  /** Full 64-hex id; the short id (hostname fallback) is resolved to it. */
  Id?: string
  Name?: string
  /** Overlay layer paths on the host; `UpperDir` is the container's writable layer. */
  GraphDriver?: { Data?: { UpperDir?: string } | null } | null
  Mounts?: InspectedMount[]
  /** `--tmpfs` / compose `tmpfs:` are listed here, NOT in `Mounts`. */
  HostConfig?: { Tmpfs?: Record<string, string> | null }
}

type Env = Record<string, string | undefined>

/** Everything the guard touches outside itself, injectable so tests never need a real daemon. */
export interface GuardDeps {
  env: Env
  exists: (p: string) => boolean
  readFile: (p: string) => string
  hostname: () => string
  inspect: (containerId: string) => Promise<InspectedContainer>
  /** `GET /containers/json`: running containers, to spot ones that share another's network namespace. */
  listContainers: () => Promise<ListedContainer[]>
  /**
   * Proof that the daemon sees the directory this process writes: put a random file into `dataPath`
   * and ask the daemon whether container `containerId` has it at the same path. Unlike the files
   * under /etc (which a bind can fake), this is true only when the inspected container's `dataPath`
   * is the directory we write to. Absent or false: not proven, and the bind source comparison decides.
   */
  visibleToDaemon?: (containerId: string, dataPath: string) => Promise<boolean>
  /**
   * Resolve every symlink of a path (`fs.realpathSync`), throwing when it cannot. The layer proof
   * needs it: a layer directory that is a symlink into a bind mount would put the nonce in the
   * bind's host directory, where another container can see it too. Absent: paths are used as given.
   */
  realpath?: (p: string) => string
}

/** One entry of `GET /containers/json`. Only the fields the guard reads. */
export interface ListedContainer {
  Id?: string
  Names?: string[]
  HostConfig?: { NetworkMode?: string }
}

export type GuardResult =
  | { status: 'ok'; reason: 'bind-mount' | 'not-in-container' | 'development' | 'disabled'; dataPath: string; message?: undefined }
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
/**
 * `GET /containers/json` is ~2.5 KB per Compose container (labels, networks, ports) and cannot be
 * trimmed, so the container list gets a far larger cap: 64 MiB is ~25 000 containers, i.e. ~2800
 * Supabase projects. A cap that is hit must not block every compose call of a correct panel.
 */
const MAX_LIST_BYTES = 64 * 1024 * 1024
const DEFAULT_SOCKET = '/var/run/docker.sock'

/**
 * The id of the container this process runs in.
 *
 * Primary source: `/proc/self/mountinfo`. Docker bind-mounts `/etc/hostname`, `/etc/hosts` and
 * `/etc/resolv.conf` from `/var/lib/docker/containers/<64-hex id>/`, which survives a custom
 * `hostname:`. Fallback: the default hostname, which is the 12-hex short id. Both are validated as
 * hex before they go into an API path.
 */
export function findSelfContainerId(mountinfo: string, hostname: string): string | null {
  return findSelfContainer(mountinfo, hostname)?.id ?? null
}

/**
 * Same as `findSelfContainerId`, plus where the id came from: `fromDockerFiles` is true for the full id
 * read from Docker's own `containers/<id>/` files, false for the hostname fallback (which the panel
 * can set itself and which a shared network namespace passes on from another container).
 */
function findSelfContainer(mountinfo: string, hostname: string): { id: string; fromDockerFiles: boolean } | null {
  // Only the files Docker itself places in the container's own directory count: a bind of ANOTHER
  // container's directory (a log shipper) has a different mount point. Field 4 is the path inside
  // the source filesystem, so with a data-root on its own disk or at a custom path it reads
  // `/containers/<id>/hostname` without any `/docker/` in front.
  for (const line of mountinfo.split('\n')) {
    const fields = line.split(' ')
    if (!OWN_CONTAINER_FILES.has(fields[4] ?? '')) continue
    const m = CONTAINER_DIR.exec(fields[3] ?? '')
    if (m) return { id: m[1], fromDockerFiles: true }
  }
  return HEX_ID.test(hostname) ? { id: hostname, fromDockerFiles: false } : null
}

/** Directories that normally lie in the container's own writable layer, for the layer nonce. */
const LAYER_DIRS = ['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt']
const OWN_CONTAINER_FILES = new Set(['/etc/hostname', '/etc/hosts', '/etc/resolv.conf'])
const CONTAINER_DIR = /(?:^|\/)containers\/([0-9a-f]{64})\//

/** True when mountinfo shows Docker's per-container files, i.e. this process runs in a container. */
function hasContainerFiles(mountinfo: string): boolean {
  return mountinfo.split('\n').some((line) => {
    const fields = line.split(' ')
    return OWN_CONTAINER_FILES.has(fields[4] ?? '') && CONTAINER_DIR.test(fields[3] ?? '')
  })
}

/** Mounts every container has that `Mounts` does not list: /proc, /sys, /dev and Docker's /etc files. */
function isRuntimeMount(p: string): boolean {
  return OWN_CONTAINER_FILES.has(p) || ['/proc', '/sys', '/dev'].some((d) => isUnder(p, d))
}

interface OwnMount {
  id: string
  parent: string
  /** Field 4: the path of the mount inside its source filesystem. */
  root: string
  point: string
}

/** Mounts in /proc/self/mountinfo (ids, root, mount point; octal escapes decoded), without the root mount. */
function parseMounts(mountinfo: string): OwnMount[] {
  const mounts: OwnMount[] = []
  const decode = (f: string) => norm(f.replace(/\\([0-7]{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8))))
  for (const line of mountinfo.split('\n')) {
    const fields = line.split(' ')
    const field = fields[4]
    if (!field || !field.startsWith('/')) continue
    const point = decode(field)
    if (point !== '/') mounts.push({ id: fields[0], parent: fields[1], root: decode(fields[3] || '/'), point })
  }
  return mounts
}

/** `upperdir=` of the root overlay in /proc/self/mountinfo: the host path of this container's writable layer. */
function rootUpperDir(mountinfo: string): string | null {
  for (const line of mountinfo.split('\n')) {
    const fields = line.split(' ')
    if (fields[4] !== '/') continue
    const m = /(?:^|[ ,])upperdir=([^, ]+)/.exec(line.slice(line.indexOf(' - ')))
    if (m) return norm(m[1].replace(/\\([0-7]{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8))))
  }
  return null
}

/**
 * Can the host path `source` and the in-filesystem path `root` be the same directory? `root` is
 * relative to the filesystem the bind came from, `source` is a full host path, so one must end with
 * the other (whole segments): `/smt` on its own disk mounted at `/srv`, `/@/srv/smt` on a btrfs
 * subvolume. Two unrelated directories (`/srv/other` vs `/srv/smt`) fail.
 */
function sameDirectory(root: string, source: string): boolean {
  const a = norm(root)
  const b = norm(source)
  // Never accept `/` as a suffix: a bind from the root of ANOTHER disk looks the same as a dedicated
  // disk mounted at DATA_PATH. That case is settled by the nonce file (visibleToDaemon), not here.
  const endsWith = (long: string, short: string) => short !== '/' && (long === short || long.endsWith(short))
  return endsWith(a, b) || endsWith(b, a) || (a === b)
}

/** Absolute, normalised, no trailing slash. */
function norm(p: string): string {
  return path.posix.normalize(p).replace(/(.)\/+$/, '$1')
}

/** True when `child` is `dir` itself or below it (whole path segments, not a string prefix). */
function isUnder(child: string, dir: string): boolean {
  return child === dir || child.startsWith(dir === '/' ? '/' : `${dir}/`)
}

/** Reads the mounts and decides. Pure apart from the injected deps. */
export async function checkDataPath(deps: GuardDeps): Promise<GuardResult> {
  const env = deps.env
  const dataPath = norm(getDataPath(env))

  if (env.DATA_PATH_GUARD_DISABLED === '1' || env.DATA_PATH_GUARD_DISABLED === 'true') {
    return { status: 'ok', reason: 'disabled', dataPath }
  }
  if ((env[ENV_MODE] || 'development') !== 'production') {
    return { status: 'ok', reason: 'development', dataPath }
  }

  let mountinfo = ''
  try {
    mountinfo = deps.readFile('/proc/self/mountinfo')
  } catch {
    // no /proc (not Linux): the .dockerenv test below still decides
  }
  const inContainer =
    deps.exists('/.dockerenv') || deps.exists('/run/.containerenv') || hasContainerFiles(mountinfo)
  if (!inContainer) return { status: 'ok', reason: 'not-in-container', dataPath }

  const mismatch = (detail: string): GuardResult => ({
    status: 'mismatch',
    dataPath,
    message:
      `DATA_PATH ${dataPath} is not visible to the host Docker daemon at the same path: ${detail}. ` +
      `Project files are written here but \`docker compose\` runs on the host, so the data directory must be ` +
      `bind-mounted at the identical path inside and outside the container ` +
      `(\`-v ${dataPath}:${dataPath}\`, \`DATA_PATH=${dataPath}\`).`,
  })

  if (!path.posix.isAbsolute(dataPath)) {
    return mismatch(`it is not an absolute path, so compose would resolve it against the host's working directory (set an absolute DATA_PATH)`)
  }

  const unverified = (why: string): GuardResult => ({
    status: 'unverified',
    dataPath,
    message: `could not verify that DATA_PATH ${dataPath} is mounted at the same path on the host: ${why}`,
  })

  const visible = async (containerId: string, dir: string): Promise<boolean> => {
    try {
      return (await deps.visibleToDaemon?.(containerId, dir)) === true
    } catch {
      return false
    }
  }

  const self = findSelfContainer(mountinfo, deps.hostname())
  const id = self?.id
  if (!id) return unverified('could not determine this container\'s id (custom hostname and no container mounts in /proc/self/mountinfo)')

  let container: InspectedContainer
  try {
    container = await deps.inspect(id)
  } catch (error) {
    return unverified(error instanceof Error ? error.message : String(error))
  }

  // tmpfs mounts are not in `Mounts`; at or below DATA_PATH they put project files in RAM, which the
  // host daemon never sees.
  const tmpfsRaw = container?.HostConfig?.Tmpfs
  const tmpfsPaths =
    tmpfsRaw && typeof tmpfsRaw === 'object' && !Array.isArray(tmpfsRaw) ? Object.keys(tmpfsRaw).map(norm) : []

  const raw = container?.Mounts
  if (!Array.isArray(raw)) return unverified('the Docker API answer has no Mounts list')
  const mounts: (InspectedMount & { Destination: string })[] = []
  for (const m of raw) {
    if (!m || typeof m !== 'object' || typeof m.Destination !== 'string') {
      return unverified('the Docker API answer has a malformed mount entry')
    }
    mounts.push({ ...m, Destination: norm(m.Destination) })
  }

  // 0. Is this the container we are running in? The id comes from /etc/hostname etc., which a
  //    container in another container's network namespace (`network_mode: container:<x>`) shares with
  //    that container. Judging someone else's mounts would refuse a correct panel or pass a wrong
  //    one, so the daemon's answer must agree with our own mount table around DATA_PATH, and the
  //    container must be provably this one (see the identity check below).
  const ownMounts = parseMounts(mountinfo)
  if (ownMounts.length === 0) {
    return unverified("/proc/self/mountinfo is not readable, so the daemon's answer cannot be checked against this process")
  }
  const own = ownMounts.map((m) => m.point)
  const near = (p: string) => isUnder(p, dataPath) || isUnder(dataPath, p)
  const listed = new Set(mounts.map((m) => m.Destination))
  const claimed = new Set([...listed, ...tmpfsPaths])
  // A host submount below a listed bind (a backup disk, one dataset per project) rides along in the
  // recursive bind: it is in our table but not in `Mounts`, and its parent chain leads to the bind.
  const byId = new Map(ownMounts.map((m) => [m.id, m]))
  const ridesAlong = (m: OwnMount): boolean => {
    let cur = byId.get(m.parent)
    for (let hops = 0; cur && hops < 64; hops++) {
      if (listed.has(cur.point)) return true
      cur = byId.get(cur.parent)
    }
    return false
  }
  const unexplained = ownMounts.find((m) => near(m.point) && !isRuntimeMount(m.point) && !claimed.has(m.point) && !ridesAlong(m))?.point
  const unseen = mounts.map((m) => m.Destination).find((d) => near(d) && !own.includes(d))
  if (unexplained || unseen) {
    return unverified(
      `the Docker API answer for container ${id.slice(0, 12)} does not match this process's own mounts ` +
        `(${unexplained ? `${unexplained} is mounted here but not listed there` : `${unseen} is listed there but not mounted here`}); ` +
        `this happens when the panel shares another container's network namespace (\`network_mode: container:<x>\`), ` +
        `which also shares /etc/hostname. Set DATA_PATH_GUARD_DISABLED=1 only after checking the mounts yourself`
    )
  }

  // 0b. Is the answer provably about THIS container? Mount points agreeing is not enough: a sidecar
  //     can list the same points from other sources. Compare what we can see of the source side.
  //     (1) the writable layer: our root overlay's upperdir must be the container's UpperDir;
  //     (2) per bind: the directory inside its source filesystem (mountinfo field 4) must be the
  //         one the daemon names as Source.
  const upper = rootUpperDir(mountinfo)
  const claimedUpper = container?.GraphDriver?.Data?.UpperDir
  if (upper && typeof claimedUpper === 'string' && norm(claimedUpper) !== upper) {
    return unverified(
      `container ${id.slice(0, 12)} is not the container this process runs in (its writable layer is not ours); ` +
        `this happens when the panel shares another container's network namespace (\`network_mode: container:<x>\`). ` +
        `Set DATA_PATH_GUARD_DISABLED=1 only after checking the mounts yourself`
    )
  }
  //     (3) no writable-layer proof (the containerd snapshotter, Docker 29's default, reports no
  //         UpperDir): the bind sources are all we could compare, and a wrong panel whose bind comes
  //         from another filesystem can look the same. The id came from /etc/hostname, which a
  //         container shares with the one whose network namespace it joins, so when ANY container
  //         joins the inspected one's namespace we cannot tell who we are: unverified.
  let identityProven = !!(upper && typeof claimedUpper === 'string')
  //     (4) A nonce in a directory that only this container's own writable layer covers (no mount of
  //         ours lies over it). Only the container whose layer it is can see it, so the answer is about
  //         THIS container whatever /etc/hostname, /etc/hosts and /etc/resolv.conf say, and also in a
  //         shared network namespace. Every later decision rests on the answer only after this proof,
  //         or after the per-mount proof below.
  const answeredFullId = typeof container?.Id === 'string' ? container.Id.toLowerCase() : ''
  const proofId = id.length === 64 ? id : /^[0-9a-f]{64}$/.test(answeredFullId) && answeredFullId.startsWith(id) ? answeredFullId : null
  if (!identityProven && proofId) {
    for (const layerDir of LAYER_DIRS) {
      // Only a directory that REALLY lies in our writable layer proves anything: resolve every
      // symlink (ancestors too) and refuse a dir that ends at or below a mount of ours. A dir that
      // cannot be resolved gives no proof. It is resolved again afterwards, so a link swapped while
      // the daemon was asked does not count either.
      const resolveLayer = (): string | null => {
        try {
          const r = deps.realpath ? deps.realpath(layerDir) : layerDir
          return typeof r === 'string' && path.posix.isAbsolute(r) ? r : null
        } catch {
          return null
        }
      }
      const dir = resolveLayer()
      if (dir === null || ownMounts.some((m) => isUnder(dir, m.point))) continue
      if ((await visible(proofId, dir)) && resolveLayer() === dir) {
        identityProven = true
        break
      }
    }
  }
  if (!identityProven) {
    let listed: ListedContainer[]
    try {
      listed = await deps.listContainers()
    } catch (error) {
      return unverified(
        `could not list the containers to rule out a shared network namespace: ${error instanceof Error ? error.message : String(error)}`
      )
    }
    if (!Array.isArray(listed)) return unverified('the Docker API container list is malformed')
    // The hostname fallback yields the 12-hex short id, but Docker lists a sharer's NetworkMode as
    // `container:<full 64-hex id>`. Take the full id from the daemon's own answer, which must be a
    // 64-hex id that the id we asked for is a prefix of; without it no sharer can be matched.
    const answeredId = typeof container?.Id === 'string' ? container.Id.toLowerCase() : ''
    const fullId = id.length === 64 ? id : /^[0-9a-f]{64}$/.test(answeredId) && answeredId.startsWith(id) ? answeredId : null
    if (!fullId) {
      return unverified(`the Docker API answer for container ${id.slice(0, 12)} does not carry its full id, so a shared network namespace cannot be ruled out`)
    }
    const names = [container?.Name, ...(listed.find((c) => c?.Id === fullId)?.Names ?? [])]
      .filter((n): n is string => typeof n === 'string')
      .map((n) => n.replace(/^\//, ''))
    const sharer = listed.find((c) => {
      const mode = c?.HostConfig?.NetworkMode
      if (typeof mode !== 'string' || !mode.startsWith('container:') || c?.Id === fullId) return false
      const target = mode.slice('container:'.length)
      return target !== '' && (fullId === target || (target.length >= 12 && fullId.startsWith(target)) || names.includes(target))
    })
    if (sharer) {
      return unverified(
        `container ${id.slice(0, 12)} is the network namespace of another container (\`network_mode: container:<x>\`), ` +
          `and the Docker daemon reports no writable layer to prove which of them this process is. ` +
          `Set DATA_PATH_GUARD_DISABLED=1 only after checking the mounts yourself`
      )
    }
    // The container really is in the daemon's list (a truthful list always has the running panel) and
    // nothing joins its namespace. The ids in /etc/hostname, /etc/hosts and /etc/resolv.conf still
    // prove nothing by themselves: an operator can bind another container's file there. What cannot
    // be faked is a file we write into DATA_PATH that the daemon then finds in that container at the
    // same path. With that proof the source comparison below must not decide (it cannot tell a
    // symlinked or host-bind-mounted data directory from a different one); without it, it does.
    const rootProven = listed.some((c) => c?.Id === fullId) && (await visible(fullId, dataPath))
    // The /etc files and the DATA_PATH root are all a forged identity can get right. Without a layer
    // proof, every own mount below DATA_PATH must be the very directory the inspected container sees
    // there too, and a tmpfs it lists near DATA_PATH must be one we have: otherwise its Mounts, Tmpfs
    // and rides-along answers describe somebody else's mounts.
    if (rootProven) {
      const below = ownMounts.filter((m) => m.point !== dataPath && isUnder(m.point, dataPath) && !isRuntimeMount(m.point))
      if (below.length > 32) {
        return unverified('more than 32 mounts below DATA_PATH, so this process cannot be told apart from another container')
      }
      for (const m of below) {
        if (!(await visible(fullId, m.point))) {
          return unverified(
            `container ${id.slice(0, 12)} does not see ${m.point} as the directory this process has there, so it is not provably the container this process runs in ` +
              `(\`network_mode: container:<x>\` or a forged /etc/hostname?). Set DATA_PATH_GUARD_DISABLED=1 only after checking the mounts yourself`
          )
        }
      }
      const foreignTmpfs = tmpfsPaths.find((t) => near(t) && !own.includes(t))
      if (foreignTmpfs) {
        return unverified(`the Docker API answer lists a tmpfs at ${foreignTmpfs} that this process does not have`)
      }
    }
    identityProven = rootProven
  }
  // Source check: only when identity is not proven. mountinfo field 4 is the directory after the
  // kernel resolved symlinks and host binds; `Source` is the path as the operator wrote it.
  for (const m of identityProven ? [] : mounts) {
    if (!near(m.Destination) || m.Type !== 'bind' || typeof m.Source !== 'string') continue
    const here = ownMounts.find((o) => o.point === m.Destination)
    if (here && !sameDirectory(here.root, m.Source)) {
      return unverified(
        `the Docker API answer for container ${id.slice(0, 12)} says ${m.Destination} comes from ${m.Source}, ` +
          `but this process has it from ${here.root} of its source filesystem: it is a different container ` +
          `(the panel shares another container's network namespace, \`network_mode: container:<x>\`?). ` +
          `Set DATA_PATH_GUARD_DISABLED=1 only after checking the mounts yourself`
      )
    }
  }

  // 1. The mount that holds DATA_PATH: the most specific one whose destination covers it.
  const covering = mounts.filter((m) => isUnder(dataPath, m.Destination)).sort((a, b) => b.Destination.length - a.Destination.length)[0]

  // A tmpfs at or below DATA_PATH keeps project files in RAM. One on an ANCESTOR only counts when no
  // more specific mount covers DATA_PATH: a bind on top of it is what the host sees.
  const shadowedByCovering = (t: string) => !!covering && covering.Destination !== t && isUnder(covering.Destination, t)
  const tmpfsHit = tmpfsPaths.find((t) => isUnder(t, dataPath) || (isUnder(dataPath, t) && !shadowedByCovering(t)))
  if (tmpfsHit) {
    return mismatch(`${tmpfsHit} is a tmpfs mount, so its files live in memory inside the container and the host cannot see them`)
  }
  if (!covering) {
    const sub = mounts.filter((m) => isUnder(m.Destination, dataPath)).map((m) => m.Destination)
    return mismatch(
      sub.length
        ? `it is not a mount of its own: only ${sub.join(', ')} are mounted, the rest of the data directory lives in the container's own filesystem and the host cannot see it`
        : `the container has no mount for it`
    )
  }
  if (covering.Type !== 'bind' || typeof covering.Source !== 'string') {
    const where = covering.Source ? ` (host side ${covering.Source})` : ''
    return mismatch(`the container mounts it as ${covering.Type ?? 'unknown'} at ${covering.Destination}${where}, not as a host bind mount`)
  }
  const hostPath = norm(path.posix.join(covering.Source, path.posix.relative(covering.Destination, dataPath)))
  if (hostPath !== dataPath) {
    return mismatch(`on the host it is ${hostPath} (mount ${covering.Source} -> ${covering.Destination})`)
  }

  // 2. Mounts nested below DATA_PATH must also be same-path binds, or compose resolves that part elsewhere.
  for (const m of mounts) {
    if (m === covering || !isUnder(m.Destination, dataPath) || m.Destination === dataPath) continue
    if (m.Type !== 'bind' || typeof m.Source !== 'string' || norm(m.Source) !== m.Destination) {
      return mismatch(`the nested mount ${m.Destination} comes from ${m.Source ?? m.Type ?? 'elsewhere'}, not from the same path on the host`)
    }
  }

  return { status: 'ok', reason: 'bind-mount', dataPath }
}

export interface DockerInspectOptions {
  socketPath?: string
  /** Value of `DOCKER_HOST`; only `unix://` is supported. */
  dockerHost?: string
  timeoutMs?: number
}

/** `GET <apiPath>` over the docker unix socket, with a size cap and a timeout; resolves the JSON body. */
function dockerGet<T>(options: DockerInspectOptions, apiPath: string, what: string, maxBytes = MAX_BODY_BYTES): Promise<T> {
  return dockerRequest<T>(options, 'GET', apiPath, what, maxBytes)
}

/** `HEAD <apiPath>`: resolves the HTTP status. */
function dockerHead(options: DockerInspectOptions, apiPath: string): Promise<number> {
  return dockerRequest<number>(options, 'HEAD', apiPath, '', MAX_BODY_BYTES)
}

function dockerRequest<T>(options: DockerInspectOptions, method: 'GET' | 'HEAD', apiPath: string, what: string, maxBytes: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
      let socketPath = options.socketPath
      if (!socketPath) {
        const host = options.dockerHost
        if (host && !host.startsWith('unix://')) {
          return reject(new Error(`DOCKER_HOST ${host.split('@').pop()} is not a unix socket; the guard can only inspect over a unix socket`))
        }
        socketPath = host ? host.slice('unix://'.length) : DEFAULT_SOCKET
      }
      const timeoutMs = options.timeoutMs ?? 5000
      const req = http.request({ socketPath, path: apiPath, method, timeout: timeoutMs }, (res) => {
        if (method === 'HEAD') {
          res.resume()
          return resolve(res.statusCode as unknown as T)
        }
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
        res.on('end', () => {
          if (res.statusCode !== 200) return reject(new Error(`Docker API answered ${res.statusCode} for ${what}`))
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as T)
          } catch {
            reject(new Error('Docker API answer is not JSON'))
          }
        })
        res.on('error', reject)
      })
      req.on('timeout', () => {
        reject(new Error(`Docker API timed out after ${timeoutMs} ms`))
        req.destroy()
      })
      req.on('error', reject)
      req.end()
  })
}

/** `GET /containers/<id>/json`. */
export function dockerInspect(options: DockerInspectOptions = {}): (id: string) => Promise<InspectedContainer> {
  return (id) => {
    if (!HEX_ID.test(id)) return Promise.reject(new Error('refusing to inspect: not a container id'))
    return dockerGet<InspectedContainer>(options, `/containers/${id}/json`, `container ${id.slice(0, 12)}`)
  }
}

/** `GET /containers/json` (running containers). */
export function dockerList(options: DockerInspectOptions = {}): () => Promise<ListedContainer[]> {
  return () => dockerGet<ListedContainer[]>(options, '/containers/json', 'the container list', MAX_LIST_BYTES)
}

/**
 * Proof that container `containerId` sees `dataPath` as the very directory this process writes to:
 * writes a random file there and asks the daemon (`HEAD /containers/<id>/archive?path=...`, 200 when
 * the path exists in the container, 404 otherwise). A bound file under /etc cannot fake this.
 * The file is removed again, also on failure. Never throws: any problem means "not proven".
 */
export function dockerVisibleToDaemon(options: DockerInspectOptions = {}): (containerId: string, dataPath: string) => Promise<boolean> {
  return async (containerId, dataPath) => {
    if (!HEX_ID.test(containerId)) return false
    const file = path.posix.join(dataPath, `.smt-guard-${crypto.randomBytes(16).toString('hex')}`)
    try {
      writeFileSync(file, '', { mode: 0o600, flag: 'wx' })
    } catch {
      return false
    }
    try {
      return (await dockerHead(options, `/containers/${containerId}/archive?path=${encodeURIComponent(file)}`)) === 200
    } catch {
      return false
    } finally {
      try {
        unlinkSync(file)
      } catch {
        // best effort: an empty dotfile
      }
    }
  }
}

function realDeps(): GuardDeps {
  return {
    env: process.env,
    exists: existsSync,
    readFile: (p) => readFileSync(p, 'utf8'),
    hostname: () => os.hostname(),
    inspect: dockerInspect({ dockerHost: process.env.DOCKER_HOST }),
    listContainers: dockerList({ dockerHost: process.env.DOCKER_HOST }),
    visibleToDaemon: dockerVisibleToDaemon({ dockerHost: process.env.DOCKER_HOST }),
    realpath: (p) => realpathSync(p),
  }
}

let okResult: GuardResult | null = null

/** For tests: forget a cached `ok`. */
export function resetDataPathGuardCache(): void {
  okResult = null
}

/**
 * Before any compose call: resolves when the data path is fine, throws {@link DataPathError} when
 * it is wrong OR cannot be verified (fail closed: a compose run on an unverifiable path is exactly
 * the silent-corruption case). A positive verdict is cached: a running container's mounts cannot
 * change.
 */
export async function assertDataPath(deps: GuardDeps = realDeps()): Promise<GuardResult> {
  if (okResult) return okResult
  const result = await checkDataPath(deps)
  if (result.status === 'ok') {
    okResult = result
    return result
  }
  throw new DataPathError(result.message)
}

/**
 * At boot: throws {@link DataPathError} on a proven mismatch so the panel refuses to run. When the
 * daemon cannot be asked yet (restarting, socket not ready) it only warns: the panel must not
 * crash-loop on a transient docker outage, and {@link assertDataPath} still blocks every compose call.
 */
export async function verifyDataPathAtStartup(deps: GuardDeps = realDeps(), warn: (message: string) => void = console.warn): Promise<void> {
  const result = await checkDataPath(deps)
  if (result.status === 'mismatch') throw new DataPathError(result.message)
  if (result.status === 'unverified') {
    warn(`[data-path-guard] ${result.message}; compose calls stay blocked until it can be verified`)
    return
  }
  if (result.status === 'ok') okResult = result
}
