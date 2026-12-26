/**
 * On-demand service groups (ADR-0003, phase 4).
 *
 * A project's compose can contain nine services, but a project that only uses Postgres and Auth is
 * paying for `realtime` (measured 230–260 MiB), `storage` (110–180 MiB), `studio` (~200 MiB) and
 * `meta` (~112 MiB) on nothing. Those are the "repeat waste" services: every instance carries its
 * own copy whether or not anybody uses it.
 *
 * This module makes the per-instance footprint follow actual use:
 *
 *   core       db, auth, rest            always on — without them there is no Supabase
 *   realtime   realtime                  when the project subscribes to changes
 *   storage    storage, imgproxy         when the project stores files
 *   functions  functions                 when the project runs edge functions
 *   dashboard  studio, meta              when somebody opens the Studio
 *
 * `dashboard` is deliberately on-demand rather than always-on: Studio is only needed while a human
 * is looking at it, and it is the single most expensive optional group.
 *
 * The enabled set is stored as a project env var (`ENABLED_SERVICES`) rather than a new column, so
 * this needs no schema migration and can be read by the same code path that reads every other
 * project setting.
 */

import path from 'node:path'

import { composeEnv } from './compose-env'
import { DataPathError } from './data-path-guard'
import { exec } from 'node:child_process'
import { promisify } from 'node:util'

const execAsync = promisify(exec)

/** Group name -> the compose service names it covers. */
export const SERVICE_GROUPS: Record<string, string[]> = {
  core: ['db', 'auth', 'rest'],
  realtime: ['realtime'],
  // storage cannot serve images without imgproxy; they travel together.
  storage: ['storage', 'imgproxy'],
  functions: ['functions'],
  dashboard: ['studio', 'meta'],
}

export const SERVICE_GROUP_NAMES = Object.keys(SERVICE_GROUPS)

/** Always present, never optional. */
export const ALWAYS_ON_GROUPS = ['core'] as const

export class ServiceGroupError extends Error {
  constructor(
    message: string,
    readonly detail: string[] = [],
    /** The docker command was killed because its timeout expired (not because it failed). */
    readonly timedOut = false
  ) {
    super(message)
    this.name = 'ServiceGroupError'
  }
}

/** The env var that records what a project wants running. */
export const ENABLED_SERVICES_KEY = 'ENABLED_SERVICES'

/**
 * Parse the `ENABLED_SERVICES` value.
 *
 * Unknown names are rejected rather than ignored: silently dropping a typo would produce a project
 * that quietly lacks a service it believes it has.
 */
export function parseEnabledGroups(value: string | undefined | null): string[] {
  if (value === undefined || value === null || value.trim() === '') {
    return [...ALWAYS_ON_GROUPS]
  }
  const parts = value
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
  const unknown = parts.filter((p) => !SERVICE_GROUP_NAMES.includes(p))
  if (unknown.length > 0) {
    throw new ServiceGroupError(
      `Unknown service group(s): ${unknown.join(', ')}. Known: ${SERVICE_GROUP_NAMES.join(', ')}`,
      unknown
    )
  }
  // core is always included, however the value was stored.
  return [...new Set([...ALWAYS_ON_GROUPS, ...parts])]
}

export function serializeEnabledGroups(groups: string[]): string {
  const unknown = groups.filter((g) => !SERVICE_GROUP_NAMES.includes(g))
  if (unknown.length > 0) {
    throw new ServiceGroupError(`Unknown service group(s): ${unknown.join(', ')}`, unknown)
  }
  return [...new Set([...ALWAYS_ON_GROUPS, ...groups])].join(',')
}

/** Compose service names for a set of groups. */
export function composeServicesFor(groups: string[]): string[] {
  const out: string[] = []
  for (const group of groups) {
    const services = SERVICE_GROUPS[group]
    if (!services) {
      throw new ServiceGroupError(`Unknown service group: ${group}`, [group])
    }
    out.push(...services)
  }
  return [...new Set(out)]
}

/**
 * Stop exactly these services, and nothing else.
 *
 * Deliberately narrower than `applyServiceGroups`: that function brings a project in line with its
 * whole declared service set, so it stops everything not declared — which is right when the user is
 * editing that set and wrong for any caller that only means to stop one thing. The idle reaper is
 * such a caller: re-applying the declared set to stop an idle dashboard also stopped `functions` on
 * every project, because `functions` was not in the declared set. The reaper's job is to stop the
 * dashboard group, so it must be unable to stop anything but the dashboard group.
 */
export async function stopServices(
  projectDir: string,
  services: string[],
  timeoutMs = 60000
): Promise<string[]> {
  const present = await composeServicesPresent(projectDir, timeoutMs)
  const target = services.filter((s) => present.has(s))
  if (target.length > 0) {
    await withProjectLock(projectDir, () => compose(projectDir, ['stop', ...target], timeoutMs))
  }
  return target
}

/**
 * Recreate specific services so they pick up a changed environment.
 *
 * `--no-deps` is not optional. Without it compose also reconciles dependencies, so recreating one
 * container can recreate its neighbours from the on-disk `.env` — which is precisely how the data
 * plane was knocked over once already. Anything that changes a single container's environment must
 * be structurally unable to touch the others.
 */
export async function recreateServices(
  projectDir: string,
  services: string[],
  timeoutMs = 120000,
  options: { alreadyLocked?: boolean } = {}
): Promise<string[]> {
  const present = await composeServicesPresent(projectDir, timeoutMs)
  const target = services.filter((s) => present.has(s))
  if (target.length > 0) {
    const up = () => compose(projectDir, ['up', '-d', '--no-deps', ...target], timeoutMs)
    // A delete owns the project until its folder and row are gone: recreating a tenant's
    // containers after that would leave containers that belong to no project.
    // A caller that already holds the project's lifecycle slot (`runUnlessDeleting`) must not queue
    // behind itself: the slot is not re-entrant.
    await (options.alreadyLocked ? up() : runUnlessDeleting(projectDir, up))
  }
  return target
}

/** The compose services that should NOT be running for a given enabled set. */
export function servicesToStop(enabledGroups: string[]): string[] {
  // Core is forced into the wanted set even if the caller forgot it. Without this,
  // `servicesToStop(['realtime'])` computes core as unwanted and returns db, auth and rest to stop —
  // i.e. it would shut down the database. The always-on groups are not negotiable, so this function
  // must not be able to express stopping them.
  const wanted = new Set(composeServicesFor([...ALWAYS_ON_GROUPS, ...enabledGroups]))
  const all = new Set(Object.values(SERVICE_GROUPS).flat())
  return [...all].filter((s) => !wanted.has(s)).sort()
}

/** Every group a project could enable, for the UI. */
export function groupCatalog(): Array<{ name: string; services: string[]; optional: boolean }> {
  return SERVICE_GROUP_NAMES.map((name) => ({
    name,
    services: SERVICE_GROUPS[name],
    optional: !ALWAYS_ON_GROUPS.includes(name as (typeof ALWAYS_ON_GROUPS)[number]),
  }))
}

export interface ApplyGroupsOptions {
  projectDir: string
  /** Groups the project wants running. */
  groups: string[]
  /**
   * Start the wanted services and stop the rest. `docker compose start|stop <service>` acts on the
   * existing containers, so this is seconds rather than a rebuild, and it preserves volumes.
   */
  timeoutMs?: number
  /**
   * How long THIS caller waits for the image download before giving up (the download itself keeps
   * running). Defaults to `pullTimeoutMs()`. Interactive callers that must answer a browser request,
   * such as the Studio gateway, pass a short value; a later call joins the same download.
   */
  pullWaitMs?: number
  /**
   * Whether this call counts as a new user decision or only re-applies a state that the caller
   * read from storage. Defaults to a decision, except for callers that pass `pullWaitMs`. The Studio
   * gateway re-applies the stored set plus `dashboard` on every root load: that is no change at all
   * and must not cancel an enable that is still downloading. A non-superseding call is itself
   * refused when a real change overtakes it.
   */
  supersede?: boolean
}

/**
 * How long a Studio page load waits for a cold image download. The download continues past this and
 * the next page load joins it, so the browser is never held for the full pull timeout.
 */
export const STUDIO_PULL_WAIT_MS = 45 * 1000

/** Default for the image pull that precedes `up -d`: a cold storage-api pull is ~1.2 GB. */
export const DEFAULT_PULL_TIMEOUT_MS = 15 * 60 * 1000
/** `child_process` timers overflow above this (the timer then fires at once). */
const MAX_TIMER_MS = 2 ** 31 - 1

/**
 * How long `docker compose pull` may run. `SMT_PULL_TIMEOUT_MS` overrides the default; anything that
 * is not a positive whole number of milliseconds a timer can hold is ignored rather than trusted,
 * because `0` or a negative value would otherwise kill every pull at once.
 */
export function pullTimeoutMs(): number {
  const raw = process.env.SMT_PULL_TIMEOUT_MS?.trim()
  if (!raw || !/^\d+$/.test(raw)) return DEFAULT_PULL_TIMEOUT_MS
  const value = Number(raw)
  return value > 0 && value <= MAX_TIMER_MS ? value : DEFAULT_PULL_TIMEOUT_MS
}

export interface ApplyGroupsResult {
  started: string[]
  stopped: string[]
  /** Services skipped because they are not in this project's compose at all. */
  absent: string[]
}

/**
 * Bring a project's running services in line with its enabled groups.
 *
 * Idempotent: starting an already-running service and stopping an already-stopped one are both
 * no-ops for compose. That matters because the Studio route calls this on every page load.
 */
export async function applyServiceGroups(options: ApplyGroupsOptions): Promise<ApplyGroupsResult> {
  const change = beginChange(
    options.projectDir,
    options.groups,
    // Callers with a bounded wait (the Studio gateway) re-apply stored state; they are not decisions.
    options.supersede ?? options.pullWaitMs === undefined
  )
  try {
    let applied = options
    if (change.foreign) {
      // Joined another change's generation: its owner decides what runs on the project.
      if (change.ownerGroups === null) {
        // A pause or delete is in flight: starting anything now would undo it.
        throw new ServiceGroupError(
          'the project is being paused or deleted; the services were not started'
        )
      }
      // Never start a group the owner does not want (a disable that is stopping storage while
      // the stored set still lists it); the dashboard is the one thing this caller adds.
      const owner = new Set(change.ownerGroups)
      applied = {
        ...options,
        groups: options.groups.filter((g) => owner.has(g) || g === 'dashboard'),
      }
    }
    return await applyServiceGroupsInner(applied, change.generation, change.foreign)
  } finally {
    change.end()
  }
}

async function applyServiceGroupsInner(
  options: ApplyGroupsOptions,
  generation: number,
  foreign: boolean
): Promise<ApplyGroupsResult> {
  const { projectDir, groups } = options
  const timeout = options.timeoutMs ?? 120000

  const present = await composeServicesPresent(projectDir, timeout)
  const wanted = composeServicesFor(groups).filter((s) => present.has(s))
  const unwanted = servicesToStop(groups).filter((s) => present.has(s))

  const absent = [
    ...composeServicesFor(groups).filter((s) => !present.has(s)),
  ]

  let started: string[] = []
  let stopped: string[] = []

  if (wanted.length > 0) {
    // Download first, with its own long wait: `up -d` pulls missing images itself, but a first
    // pull of storage-api/imgproxy takes longer than the short `up` timeout and the user then only
    // saw a truncated pull log. `--policy missing` keeps this a no-op when the images are present,
    // which is the case on every Studio page load. The wait gives up, the download does not: see
    // `pullImages`.
    // Only the caller's own wait running out says "the download continues": a pull whose process
    // was killed by its cap throws its own, different error from `pullImages`.
    const waitMs = options.pullWaitMs ?? pullTimeoutMs()
    await waitForPull(pullImages(projectDir, wanted, waitMs), waitMs, wanted)
    // Callers that joined one pull are released together. `up -d` on one project must not overlap,
    // or compose answers the losers with "container name already in use".
    await withProjectLock(projectDir, async () => {
      assertCurrent(projectDir, generation)
      try {
        await compose(projectDir, ['up', '-d', ...wanted], timeout)
      } catch (error) {
        if (error instanceof ServiceGroupError && error.timedOut) {
          throw new ServiceGroupError(
            `timed out while starting ${wanted.join(', ')} after ${Math.round(timeout / 1000)}s; try again`,
            error.detail,
            true
          )
        }
        throw error
      }
    })
    started = wanted
  }
  // A call that only re-applies stored state (Studio) and joined another change's generation must
  // not stop what that change started: the owner of the generation decides what runs.
  if (unwanted.length > 0 && !foreign) {
    await withProjectLock(projectDir, async () => {
      assertCurrent(projectDir, generation)
      return compose(projectDir, ['stop', ...unwanted], timeout)
    })
    stopped = unwanted
  }

  return { started, stopped, absent }
}

/** Upper bound for one `docker compose pull` process, so a wedged registry connection is not joined forever. */
const PULL_HARD_CAP_MS = 60 * 60 * 1000

/** The pull process outlives the wait that started it by at least this much, so the wait ends first. */
const PULL_CAP_MARGIN_MS = 60 * 1000

/**
 * Pulls running right now, keyed by project and service set. A caller that stops waiting leaves its
 * pull running; the next call for the same project joins it instead of starting a second download.
 */
const inflightPulls = new Map<string, Promise<void>>()

/**
 * Per project: the newest requested group set and how many calls are in flight. A call whose set was
 * replaced by a different, newer one is stale: the download wait can last minutes, so it may reach
 * `up -d` after the user's later change has finished. Identical requests (a retry, a Studio reload)
 * share one generation and do not cancel each other. The entry is dropped when the last call ends.
 */
const projectGenerations = new Map<
  string,
  {
    generation: number
    signature: string
    active: number
    groups: string[] | null
    ownerEndedAt: number
    /** An exclusive change (pause, delete) has returned: it no longer owns the project. */
    released: boolean
    /** Running deletes: a delete owns the project until its last step, whatever else is asked. */
    held: number
  }
>()

/** Number of projects with calls in flight (for tests: must be 0 when idle). */
export function generationStateSize(): number {
  return projectGenerations.size
}

/**
 * How long after a change finished a non-superseding caller (the Studio gateway) still treats that
 * change as the owner of the project's state. The routes store the new `ENABLED_SERVICES` only after
 * `applyServiceGroups` returns, so for a moment the stored set is the old one; a Studio load that
 * re-applies it in that window would start what the change just stopped.
 */
const SETTLE_GRACE_MS = 10 * 1000

/** The last finished change per project, kept for `SETTLE_GRACE_MS` (pruned on every new change). */
const settledChanges = new Map<
  string,
  { generation: number; signature: string; groups: string[] | null; until: number }
>()

let exclusiveCounter = 0

/**
 * `groups` null is an exclusive change (pause, delete): it always starts a new generation, so every
 * pending enable/disable becomes stale. `supersede: false` (the Studio gateway re-applying the
 * stored state) joins the generation already in flight instead of starting one; with nothing in
 * flight it starts one, so a real change that arrives later still overtakes it. A joining (foreign)
 * call never acts against its owner: see `ownerGroups` in `applyServiceGroups`.
 */
function beginChange(
  projectDir: string,
  groups: string[] | null,
  supersede = true,
  hold = false
): { generation: number; foreign: boolean; ownerGroups: string[] | null; end: () => void } {
  const signature =
    groups === null ? `exclusive:${++exclusiveCounter}` : [...new Set(groups)].sort().join(',')
  const now = Date.now()
  for (const [dir, settled] of settledChanges) {
    if (settled.until <= now) settledChanges.delete(dir)
  }
  const existing = projectGenerations.get(projectDir)
  const state = existing ?? {
    generation: 0,
    signature: '',
    active: 0,
    groups: null as string[] | null,
    ownerEndedAt: 0,
    released: false,
    held: 0,
  }
  const settled = settledChanges.get(projectDir)
  let foreign = false
  const heldByOther = state.held > 0
  if (heldByOther) {
    // A delete is running. Nothing may start on the project, not even a newer change: its `up -d`
    // would run while the folder and the row are removed and leave containers that belong to nothing.
    foreign = true
  } else if (state.active === 0 && !supersede && settled && settled.signature !== signature) {
    // Idle, but a change finished moments ago: this caller only re-applies stored state that
    // change has not stored yet. Act as its guest.
    state.generation = settled.generation
    state.signature = settled.signature
    state.groups = settled.groups
    foreign = true
  } else if (
    state.active === 0 ||
    state.released ||
    (supersede && state.signature !== signature)
  ) {
    // A released exclusive change (its command has returned) leaves only stale calls behind, still
    // waiting in a download. They stay refused (older generation); a new caller starts its own.
    state.generation += 1
    state.signature = signature
    state.groups = groups
    state.ownerEndedAt = 0
    state.released = false
  } else if (state.signature !== signature) {
    foreign = true
  }
  const holds = hold && !heldByOther
  if (holds) {
    state.held += 1
    deleteEpochs.set(projectDir, (deleteEpochs.get(projectDir) ?? 0) + 1)
    if (deleteEpochs.size > 1000) deleteEpochs.delete(deleteEpochs.keys().next().value as string)
  }
  state.active += 1
  projectGenerations.set(projectDir, state)
  const generation = state.generation
  return {
    generation,
    foreign,
    // null makes a joining caller refuse: only a pause/delete owner has no group set.
    ownerGroups: heldByOther ? null : state.groups,
    end: () => {
      state.active -= 1
      if (holds) state.held -= 1
      if (groups === null && !heldByOther && state.generation === generation) {
        // Pause/delete finished: stale enables may still be waiting, but they do not own the project.
        state.released = true
      }
      if (!foreign) state.ownerEndedAt = Date.now()
      if (state.active === 0 && projectGenerations.get(projectDir) === state) {
        projectGenerations.delete(projectDir)
        // Only an owner's own end starts the grace; guests ending later must not extend it.
        // A finished pause/delete leaves nothing to settle: Studio may act normally right away.
        if (state.ownerEndedAt > 0 && state.groups !== null) {
          settledChanges.set(projectDir, {
            generation: state.generation,
            signature: state.signature,
            groups: state.groups,
            until: state.ownerEndedAt + SETTLE_GRACE_MS,
          })
        }
      }
    },
  }
}

/**
 * Run a state-changing compose command (pause, delete) as the newest change on the project: calls
 * still waiting for a download become stale and are refused, and `fn` is serialised with any
 * `up -d` / `stop` already running, so a stale call can neither overlap it nor undo it.
 *
 * `hold` (delete): the change owns the project until `fn` returns, not only until its compose
 * command has. Every other call on the project is refused meanwhile, newer ones included.
 */
export async function runExclusiveChange<T>(
  projectDir: string,
  fn: () => Promise<T>,
  options: { hold?: boolean } = {}
): Promise<T> {
  const change = beginChange(projectDir, null, true, options.hold ?? false)
  if (change.foreign) {
    // Only a running delete makes an exclusive change foreign.
    change.end()
    throw new ServiceGroupError('the project is being deleted; nothing was changed')
  }
  try {
    return await withProjectLock(projectDir, fn)
  } finally {
    change.end()
  }
}

/** Deletes started per project directory (one number per deleted project, kept for this process). */
const deleteEpochs = new Map<string, number>()

/**
 * Run a command that starts containers (resume, redeploy) unless a delete owns the project. It is
 * refused at once while a delete runs, and also when a delete started or finished while it queued
 * behind the delete's lock: the project is gone, so starting it would only recreate containers.
 */
export async function runUnlessDeleting<T>(projectDir: string, fn: () => Promise<T>): Promise<T> {
  const refuse = () => new ServiceGroupError('the project is being deleted; nothing was started')
  if ((projectGenerations.get(projectDir)?.held ?? 0) > 0) throw refuse()
  const epoch = deleteEpochs.get(projectDir) ?? 0
  return withProjectLock(projectDir, async () => {
    if ((projectGenerations.get(projectDir)?.held ?? 0) > 0) throw refuse()
    if ((deleteEpochs.get(projectDir) ?? 0) !== epoch) throw refuse()
    return fn()
  })
}

function assertCurrent(projectDir: string, generation: number): void {
  if (projectGenerations.get(projectDir)?.generation !== generation) {
    throw new ServiceGroupError(
      'this change was replaced by a newer change to the same project and was not applied; ' +
        "check the project's current services"
    )
  }
}

/** Tail of the `up -d` / `stop` queue per project directory. */
const projectLocks = new Map<string, Promise<unknown>>()

/** Run `fn` after every earlier call for the same project has finished (success or not). */
async function withProjectLock<T>(projectDir: string, fn: () => Promise<T>): Promise<T> {
  const previous = projectLocks.get(projectDir) ?? Promise.resolve()
  const run = previous.then(fn, fn)
  const tail = run.catch(() => undefined)
  projectLocks.set(projectDir, tail)
  try {
    return await run
  } finally {
    if (projectLocks.get(projectDir) === tail) projectLocks.delete(projectDir)
  }
}

/**
 * Start `docker compose pull`, or join the one already running for these services.
 *
 * The pull is not bound to the caller's wait: killing compose on a timeout cancels the download, so
 * "the download continues in the background" would be untrue and every retry would start from zero.
 * The process has its own cap, never shorter than the wait that started it. When that cap kills it,
 * nothing continues, and the error says so.
 */
function pullImages(projectDir: string, services: string[], waitMs: number): Promise<void> {
  const key = `${projectDir}\0${[...services].sort().join(',')}`
  const running = inflightPulls.get(key)
  if (running) return running
  // Clamped: a timer above 2^31-1 ms fires at once.
  // The cap follows the configured timeout as well as the starter's wait: a short-wait caller (the
  // Studio gateway) may start a pull that a later caller joins with the full SMT_PULL_TIMEOUT_MS.
  const capMs = Math.min(
    MAX_TIMER_MS,
    Math.max(PULL_HARD_CAP_MS, waitMs + PULL_CAP_MARGIN_MS, pullTimeoutMs() + PULL_CAP_MARGIN_MS)
  )
  const pull = compose(projectDir, ['pull', '--policy', 'missing', ...services], capMs)
    .then(() => undefined)
    .catch((error: unknown) => {
      if (error instanceof ServiceGroupError && error.timedOut) {
        throw new ServiceGroupError(
          `stopped downloading images for ${services.join(', ')} after ${Math.round(capMs / 60000)} min ` +
            'without finishing; try again, the download restarts and keeps the layers it already has',
          error.detail,
          true
        )
      }
      throw error
    })
    .finally(() => {
      inflightPulls.delete(key)
    })
  // The pull may outlive every caller that waited for it; its failure must not become an unhandled
  // rejection. Callers still see the rejection through the promise they await.
  pull.catch(() => undefined)
  inflightPulls.set(key, pull)
  return pull
}

/** Wait for a pull for at most `waitMs`; on expiry throw a timeout error and leave the pull running. */
async function waitForPull(pull: Promise<void>, waitMs: number, services: string[]): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const expired = new Promise<'expired'>((resolve) => {
    timer = setTimeout(() => resolve('expired'), waitMs)
  })
  try {
    const outcome = await Promise.race([pull.then(() => 'done' as const), expired])
    if (outcome === 'expired') throw downloadTimeoutError(services, [])
  } finally {
    clearTimeout(timer)
  }
}

function downloadTimeoutError(services: string[], detail: string[]): ServiceGroupError {
  return new ServiceGroupError(
    `timed out while downloading images for ${services.join(', ')}; ` +
      'try again, the download continues in the background',
    detail,
    true
  )
}

/**
 * Is the project's database container running? `status = active` in the panel's table does not say
 * so: a project is `active` before its first deploy, stays `active` when its containers were stopped
 * outside the panel, and a pause writes `paused` only after it has released the lifecycle slot.
 * Anything that would start a single service (`up -d --no-deps auth`) asks Docker first, so it never
 * leaves that service running alone without its database. A Docker failure propagates: no answer is
 * not a yes.
 */
export async function projectIsUp(projectDir: string, timeoutMs = 60000): Promise<boolean> {
  const { stdout } = await compose(projectDir, ['ps', '--status', 'running', '--services'], timeoutMs)
  return stdout.split('\n').some((l) => l.trim() === 'db')
}

/** Compose service names declared in the project's compose file. */
export async function composeServicesPresent(
  projectDir: string,
  timeoutMs = 60000
): Promise<Set<string>> {
  const { stdout } = await compose(projectDir, ['config', '--services'], timeoutMs)
  return new Set(
    stdout
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
  )
}

async function compose(
  projectDir: string,
  args: string[],
  timeoutMs: number
): Promise<{ stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execAsync(`docker compose ${args.join(' ')}`, {
      cwd: projectDir,
      env: await composeEnv(projectDir),
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
    })
    return { stdout, stderr }
  } catch (error) {
    // The guard's refusal keeps its own type and message: it is not a compose failure, and callers
    // that carry on after a compose error must be able to tell the two apart.
    if (error instanceof DataPathError) throw error
    const message = sanitizeComposeOutput(error instanceof Error ? error.message : String(error))
    throw new ServiceGroupError(
      `docker compose ${args[0]} failed in ${path.basename(projectDir)}: ${message}`,
      [message],
      isExecTimeout(error)
    )
  }
}

/**
 * `child_process.exec` kills the child when its `timeout` expires and reports `killed: true`. The
 * signal is not a reliable marker: compose traps SIGTERM and exits 255, and then (busybox sh in the
 * panel image) the error carries `signal: null, code: 255`. A process killed for exceeding
 * `maxBuffer` is also `killed`, but carries a string error code and is a real failure.
 */
function isExecTimeout(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false
  const e = error as { killed?: unknown; code?: unknown }
  return e.killed === true && typeof e.code !== 'string'
}

/** Image-layer progress from the daemon: `<layer id> Downloading [====>   ] 1MB/9MB`. */
const LAYER_PROGRESS =
  /^[0-9a-f]{3,64}\s+(Pulling fs layer|Waiting|Downloading|Extracting|Verifying Checksum|Download complete|Pull complete|Already exists)\b/
/** Compose status lines: ` ⠿ storage Pulling`, ` ✔ Container demo-db Healthy`. */
const COMPOSE_STATUS =
  /^(?:[\u2800-\u28ff✔✘]\s+)?(?:(?:Container|Image|Network|Volume)\s+\S+\s+(?:Pulling|Pulled|Creating|Created|Starting|Started|Running|Waiting|Healthy|Stopping|Stopped|Recreate|Recreated|Removing|Removed|Interrupted)|\S+\s+(?:Pulling|Pulled|Interrupted|Skipped(?: - .*)?))$/
/** Blank-default env warnings (`variable is not set`) are noise, not the cause of a failure. */
const COMPOSE_WARNING = /^time="[^"]*"\s+level=(?:warning|info)\b/

const MAX_ERROR_CHARS = 2000

/**
 * Make docker compose output fit for a user: drop image-pull progress, redraws and env warnings,
 * keep the lines that say what went wrong, and cap the length at the tail (where the error is).
 */
export function sanitizeComposeOutput(text: string): string {
  const kept = text
    .split(/\r\n|\r|\n/)
    .map((line) => line.trim())
    .filter(
      (line) =>
        line !== '' &&
        !LAYER_PROGRESS.test(line) &&
        !COMPOSE_STATUS.test(line) &&
        !COMPOSE_WARNING.test(line)
    )
    .join('\n')
  return kept.length > MAX_ERROR_CHARS ? kept.slice(-MAX_ERROR_CHARS) : kept
}

/**
 * Wait until the named containers are running and, where the compose defines a healthcheck, healthy.
 *
 * Without this, starting a group on demand returns to the user before the service can answer, so the
 * first click on Studio shows a gateway 503 and only the second works. Waiting here turns a cold
 * start into a single, slightly slower request instead of a visible error.
 *
 * Best-effort: a container with no healthcheck counts as ready once running, and the timeout returns
 * rather than throwing, because failing to observe readiness is not the same as failing to start.
 */
export async function waitForServicesRunning(
  containerNames: string[],
  timeoutMs = 45000,
  pollMs = 1500
): Promise<{ ready: string[]; pending: string[] }> {
  const deadline = Date.now() + timeoutMs
  let pending = [...containerNames]

  while (pending.length > 0 && Date.now() < deadline) {
    const still: string[] = []
    for (const name of pending) {
      try {
        const { stdout } = await execAsync(
          `docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' ${name}`,
          { timeout: 10000 }
        )
        const [status, health] = stdout.trim().split('|')
        const ready = status === 'running' && (health === 'healthy' || health === 'none')
        if (!ready) still.push(name)
      } catch {
        // Container not created yet — keep waiting.
        still.push(name)
      }
    }
    pending = still
    if (pending.length > 0) await new Promise((r) => setTimeout(r, pollMs))
  }

  return { ready: containerNames.filter((n) => !pending.includes(n)), pending }
}
