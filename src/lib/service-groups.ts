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
  if (target.length > 0) await compose(projectDir, ['stop', ...target], timeoutMs)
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
  timeoutMs = 120000
): Promise<string[]> {
  const present = await composeServicesPresent(projectDir, timeoutMs)
  const target = services.filter((s) => present.has(s))
  if (target.length > 0) await compose(projectDir, ['up', '-d', '--no-deps', ...target], timeoutMs)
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
}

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
    // Download first, with its own long timeout: `up -d` pulls missing images itself, but a first
    // pull of storage-api/imgproxy takes longer than the short `up` timeout and the user then only
    // saw a truncated pull log. `--policy missing` keeps this a no-op when the images are present,
    // which is the case on every Studio page load.
    try {
      await compose(projectDir, ['pull', '--policy', 'missing', ...wanted], pullTimeoutMs())
    } catch (error) {
      if (error instanceof ServiceGroupError && error.timedOut) {
        throw new ServiceGroupError(
          `timed out while downloading images for ${wanted.join(', ')}; ` +
            'try again, the download continues in the background',
          error.detail,
          true
        )
      }
      throw error
    }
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
    started = wanted
  }
  if (unwanted.length > 0) {
    await compose(projectDir, ['stop', ...unwanted], timeout)
    stopped = unwanted
  }

  return { started, stopped, absent }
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
    const message = sanitizeComposeOutput(error instanceof Error ? error.message : String(error))
    throw new ServiceGroupError(
      `docker compose ${args[0]} failed in ${path.basename(projectDir)}: ${message}`,
      [message],
      isExecTimeout(error)
    )
  }
}

/**
 * `child_process.exec` reports an expired `timeout` as `killed` + `SIGTERM` with a null exit code. A
 * process killed for exceeding `maxBuffer` is also `killed`, but carries a string error code, and is
 * a real failure the user must see.
 */
function isExecTimeout(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false
  const e = error as { killed?: unknown; signal?: unknown; code?: unknown }
  return e.killed === true && e.signal === 'SIGTERM' && typeof e.code !== 'string'
}

/** Image-layer progress from the daemon: `<layer id> Downloading [====>   ] 1MB/9MB`. */
const LAYER_PROGRESS =
  /^[0-9a-f]{3,64}\s+(Pulling fs layer|Waiting|Downloading|Extracting|Verifying Checksum|Download complete|Pull complete|Already exists)\b/
/** Compose status lines: ` ⠿ storage Pulling`, ` ✔ Container demo-db Healthy`. */
const COMPOSE_STATUS =
  /^(?:[\u2800-\u28ff✔✘]\s+)?(?:(?:Container|Image|Network|Volume)\s+\S+\s+(?:Pulling|Pulled|Creating|Created|Starting|Started|Running|Waiting|Healthy|Stopping|Stopped|Recreate|Recreated|Removing|Removed)|\S+\s+Pulling)$/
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
