import { existsSync, mkdirSync, mkdtempSync, promises as fsp, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { runExclusiveChange } from '../src/lib/service-groups'
import { buildTgz } from './helpers/tar'

/**
 * Reviewer attack cases, round 3, for multi-file edge functions (ADR-0004).
 *
 *  - The runtime restart after a replace (and after a function delete) runs AFTER the deploy has
 *    left the project's lifecycle queue. A pause (or a functions-group disable) that queued behind
 *    the deploy runs `compose stop` in that gap, the restart's inspect still saw "running", and
 *    `docker restart` then STARTS the runtime of a paused project again: the G3 hole through a
 *    lifecycle window instead of a static state.
 *  - Round 2 asked for "never create the project's docker/ dir (non-recursive mkdir under an
 *    existing docker/volumes)". The fix checks docker/ once with lstat and then still writes with
 *    `mkdir -p`, so a project folder removed after the check (a failed create's rollback, which
 *    does not take the lifecycle queue, or an operator) is recreated by the deploy.
 *  - createProject keeps a leading '-' in the slug (a name like "Ørestad" gives "-restad-<ts>"), and
 *    every docker command in edge-functions.ts passes `<slug>-edge-functions` as a bare argument:
 *    docker reads it as an option ("unknown shorthand flag"), so for such projects a replace never
 *    drops the old workers and the logs view is always empty.
 */

const mocks = vi.hoisted(() => ({
  requireProjectPermission: vi.fn(),
  recordAudit: vi.fn(async () => undefined),
  exec: vi.fn(),
}))

vi.mock('@/lib/access', () => ({
  requireProjectPermission: mocks.requireProjectPermission,
  recordAudit: mocks.recordAudit,
}))
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  exec: mocks.exec,
}))

import { POST } from '../src/app/api/projects/[id]/functions/route'
import { DELETE } from '../src/app/api/projects/[id]/functions/[name]/route'
import {
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
  functionLogs,
  restartFunctionsRuntime,
} from '../src/lib/edge-functions'

let dataDir: string
let slug: string
const projectPath = () => path.join(dataDir, 'projects', slug)
const dockerPath = () => path.join(projectPath(), 'docker')
const functionsPath = () => path.join(dockerPath(), 'volumes', 'functions')

/** What the edge runtime container is doing, as the fake daemon sees it. */
let containerState: string
let commands: string[]
/** Called when the code under test asks `docker inspect`; may delay the answer. */
let onInspect: ((answer: () => void) => void) | null

function makeProject() {
  mkdirSync(path.join(functionsPath(), 'main'), { recursive: true })
}

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-review-r3-'))
  process.env[ENV_DATA_PATH] = dataDir
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
  slug = 'proj-r3'
  vi.clearAllMocks()
  mocks.requireProjectPermission.mockImplementation(async () => ({
    project: { slug, organizationId: 'org-1' },
    session: { user: { id: 'u1', email: 'u@example.test' } },
  }))
  containerState = 'running'
  commands = []
  onInspect = null
  mocks.exec.mockImplementation((cmd: string, _opts: unknown, cb: (e: Error | null, r?: unknown) => void) => {
    commands.push(cmd)
    // Like the docker CLI: an argument starting with '-' before `--` is parsed as an option.
    const container = `${slug}-edge-functions`
    if (cmd.includes(container) && container.startsWith('-') && !cmd.includes(` -- ${container}`)) {
      return cb(Object.assign(new Error(`unknown shorthand flag: '${container[1]}' in ${container}`), { code: 125 }))
    }
    if (/^docker\s+inspect\b/.test(cmd)) {
      // The daemon answers with the state at the moment it is asked.
      const seen = containerState
      const answer = () => cb(null, { stdout: `${seen}|none\n`, stderr: '' })
      return onInspect ? onInspect(answer) : answer()
    }
    if (/^docker\s+(re)?start\b/.test(cmd)) containerState = 'running'
    if (/^docker\s+logs\b/.test(cmd)) return cb(null, { stdout: '2026-12-24T00:00:00Z booted function fn\n', stderr: '' })
    cb(null, { stdout: '', stderr: '' })
  })
})

afterEach(() => {
  vi.restoreAllMocks()
})

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms))

/** `pauseProject`'s lifecycle shape: an exclusive change whose command stops the containers. */
const pause = () =>
  runExclusiveChange(dockerPath(), async () => {
    containerState = 'exited'
  })

/**
 * When the restart asks whether the runtime runs, a pause is sent and gets a moment to run
 * before the daemon's answer ("running", as it was when asked) arrives.
 */
function pauseDuringTheRestartProbe(): { paused: () => Promise<unknown> } {
  let pausing: Promise<unknown> | null = null
  onInspect = (answer) => {
    if (pausing) return answer()
    pausing = pause()
    void tick().then(answer)
  }
  return { paused: async () => pausing }
}

function post(body: Uint8Array | string, query: string, contentType: string) {
  return POST(
    new Request(`http://panel.test/api/projects/p1/functions${query}`, {
      method: 'POST',
      body: body as BodyInit,
      headers: { 'content-type': contentType },
    }) as never,
    { params: Promise.resolve({ id: 'p1' }) }
  )
}

const fnTgz = (text: string) => buildTgz([{ path: 'index.ts', data: `Deno.serve(() => new Response("${text}"))\n` }])

describe('a pause that arrives while a replace is deploying leaves the edge runtime stopped', () => {
  const replaces: Array<[string, () => Promise<Response>]> = [
    ['function archive replace', () => post(fnTgz('v2'), '?name=fn', 'application/gzip')],
    ['_shared replace', () => post(buildTgz([{ path: 'cors.ts', data: 'export const v = 2\n' }]), '?shared=1&replace=1', 'application/gzip')],
    ['single-file JSON replace', () => post(JSON.stringify({ name: 'fn', source: 'Deno.serve(() => new Response("v2"))\n' }), '', 'application/json')],
  ]

  it.each(replaces)('%s', async (_label, replace) => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    await deploySharedArchive(slug, buildTgz([{ path: 'cors.ts', data: 'export const v = 1\n' }]))
    const race = pauseDuringTheRestartProbe()
    const res = await replace()
    await race.paused()
    expect(res.status).toBe(201)
    // The project was paused after the deploy: its runtime must be stopped, whatever order the
    // restart and the pause ran in.
    expect(containerState).toBe('exited')
  })

  it('DELETE /functions/:name', async () => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    const race = pauseDuringTheRestartProbe()
    const res = await DELETE(new Request('http://panel.test/api/projects/p1/functions/fn', { method: 'DELETE' }) as never, {
      params: Promise.resolve({ id: 'p1', name: 'fn' }),
    })
    await race.paused()
    expect(res.status).toBe(200)
    expect(containerState).toBe('exited')
  })
})

describe('a project folder removed after the liveness check is not recreated', () => {
  const calls: Array<[string, () => Promise<unknown>]> = [
    ['function archive', () => deployFunctionArchive(slug, 'fn', fnTgz('x'))],
    ['_shared merge', () => deploySharedArchive(slug, buildTgz([{ path: 'cors.ts', data: 'export {}\n' }]))],
    ['_shared replace', () => deploySharedArchive(slug, buildTgz([{ path: 'cors.ts', data: 'export {}\n' }]), { replace: true })],
    ['single-file JSON', () => deployFunction(slug, 'fn', 'Deno.serve(() => new Response("x"))\n')],
  ]

  it.each(calls)('%s', async (_label, run) => {
    makeProject()
    // A remover that does not take the lifecycle queue (a failed create's rollback, an operator)
    // deletes the project right after the deploy looked at docker/.
    const realLstat = fsp.lstat.bind(fsp)
    vi.spyOn(fsp, 'lstat').mockImplementation(async (p: Parameters<typeof fsp.lstat>[0], ...rest: unknown[]) => {
      const stat = await (realLstat as (...a: unknown[]) => Promise<unknown>)(p, ...rest)
      if (path.resolve(String(p)) === dockerPath() && existsSync(projectPath())) rmSync(projectPath(), { recursive: true })
      return stat as never
    })
    const outcome = await run().then(
      () => 'stored',
      () => 'refused'
    )
    expect(existsSync(projectPath())).toBe(false)
    expect(outcome).toBe('refused')
  })
})

describe('docker commands work for a slug that starts with "-" (a project named like "Ørestad")', () => {
  beforeEach(() => {
    slug = '-restad-1735000000000'
  })

  it('a replace restarts the running runtime', async () => {
    await expect(restartFunctionsRuntime(slug)).resolves.toBe(true)
    expect(commands.some((c) => /^docker\s+restart\b/.test(c))).toBe(true)
    expect(containerState).toBe('running')
  })

  it('a stopped runtime is still left stopped', async () => {
    containerState = 'exited'
    await expect(restartFunctionsRuntime(slug)).resolves.toBe(false)
    expect(commands.some((c) => /^docker\s+restart\b/.test(c))).toBe(false)
  })

  it('the logs view reads the runtime log', async () => {
    await expect(functionLogs(slug, 'fn')).resolves.toEqual(['2026-12-24T00:00:00Z booted function fn'])
  })

  it('the route replace reaches the runtime', async () => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    const res = await post(fnTgz('v2'), '?name=fn', 'application/gzip')
    expect(res.status).toBe(201)
    expect(commands.some((c) => /^docker\s+restart\b/.test(c))).toBe(true)
  })
})
