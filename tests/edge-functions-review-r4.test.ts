import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { runExclusiveChange } from '../src/lib/service-groups'
import { buildTgz } from './helpers/tar'

/**
 * Reviewer attack cases, round 4, for multi-file edge functions (ADR-0004).
 *
 * Round 3 moved the runtime restart into the deploy's lifecycle slot. These cases attack the rest of
 * that window: a delete instead of a pause, replaces sent after a pause, a restart that fails, many
 * replaces at once, and the liveness check against a docker/volumes that is not a directory.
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
import { deployFunctionArchive, deploySharedArchive } from '../src/lib/edge-functions'

let dataDir: string
const slug = 'proj-r4'
const projectPath = () => path.join(dataDir, 'projects', slug)
const dockerPath = () => path.join(projectPath(), 'docker')
const functionsPath = () => path.join(dockerPath(), 'volumes', 'functions')

let containerState: string
let commands: string[]
let onInspect: ((answer: () => void) => void) | null
let restartFails: boolean

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-review-r4-'))
  process.env[ENV_DATA_PATH] = dataDir
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
  vi.clearAllMocks()
  mocks.requireProjectPermission.mockImplementation(async () => ({
    project: { slug, organizationId: 'org-1' },
    session: { user: { id: 'u1', email: 'u@example.test' } },
  }))
  containerState = 'running'
  commands = []
  onInspect = null
  restartFails = false
  mocks.exec.mockImplementation((cmd: string, _opts: unknown, cb: (e: Error | null, r?: unknown) => void) => {
    commands.push(cmd)
    if (/^docker\s+inspect\b/.test(cmd)) {
      const seen = containerState
      const answer = () => cb(null, { stdout: `${seen}|none\n`, stderr: '' })
      return onInspect ? onInspect(answer) : answer()
    }
    if (/^docker\s+restart\b/.test(cmd)) {
      if (restartFails) return cb(Object.assign(new Error('Error response from daemon: boom'), { code: 1 }))
      containerState = 'running'
    }
    cb(null, { stdout: '', stderr: '' })
  })
})

afterEach(() => {
  vi.restoreAllMocks()
})

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms))
const fnTgz = (text: string) => buildTgz([{ path: 'index.ts', data: `Deno.serve(() => new Response("${text}"))\n` }])

function makeProject() {
  mkdirSync(path.join(functionsPath(), 'main'), { recursive: true })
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

const del = (name: string) =>
  DELETE(new Request(`http://panel.test/api/projects/p1/functions/${name}`, { method: 'DELETE' }) as never, {
    params: Promise.resolve({ id: 'p1', name }),
  })

/** deleteProject's lifecycle shape: a holding exclusive change that tears the stack down and removes the folder. */
const deleteProject = () =>
  runExclusiveChange(
    dockerPath(),
    async () => {
      containerState = 'removed'
      const { rmSync } = await import('node:fs')
      rmSync(projectPath(), { recursive: true, force: true })
    },
    { hold: true }
  )

const pause = () =>
  runExclusiveChange(dockerPath(), async () => {
    containerState = 'exited'
  })

describe('a project delete that arrives during the restart', () => {
  it('runs after the restart, leaves nothing running and no folder, and later deploys are 404', async () => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    let deleting: Promise<unknown> | null = null
    let late: Promise<Response> | null = null
    onInspect = (answer) => {
      if (!deleting) {
        deleting = deleteProject()
        // Sent while the delete holds the project: must be refused, never recreate the folder.
        late = post(fnTgz('v3'), '?name=fn', 'application/gzip')
        void tick().then(answer)
        return
      }
      answer()
    }
    const res = await post(fnTgz('v2'), '?name=fn', 'application/gzip')
    expect(res.status).toBe(201)
    await deleting
    const lateRes = await late!
    expect(lateRes.status).toBe(404)
    expect(containerState).toBe('removed')
    expect(existsSync(projectPath())).toBe(false)
  })
})

describe('replaces sent after a pause never start the runtime', () => {
  const replaces: Array<[string, () => Promise<Response>]> = [
    ['function archive', () => post(fnTgz('v2'), '?name=fn', 'application/gzip')],
    ['_shared merge', () => post(buildTgz([{ path: 'cors.ts', data: 'export const v = 2\n' }]), '?shared=1', 'application/gzip')],
    ['_shared replace', () => post(buildTgz([{ path: 'cors.ts', data: 'export const v = 3\n' }]), '?shared=1&replace=1', 'application/gzip')],
    ['single-file JSON', () => post(JSON.stringify({ name: 'fn', source: 'Deno.serve(() => new Response("v4"))\n' }), '', 'application/json')],
    ['DELETE /functions/:name', () => del('fn')],
  ]

  it.each(replaces)('%s: stored, no restart command, runtime stays exited', async (_label, run) => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    await deploySharedArchive(slug, buildTgz([{ path: 'cors.ts', data: 'export const v = 1\n' }]))
    await pause()
    commands = []
    const res = await run()
    expect([200, 201]).toContain(res.status)
    expect(containerState).toBe('exited')
    expect(commands.filter((c) => /^docker\s+(re)?start\b/.test(c))).toEqual([])
  })
})

describe('many replaces at once with a pause in the middle', () => {
  it('the pause is never undone, and every replace answers 201', async () => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v0'))
    const first = post(fnTgz('v1'), '?name=fn', 'application/gzip')
    await tick(5)
    const paused = pause()
    const rest = [2, 3, 4, 5].map((i) => post(fnTgz(`v${i}`), '?name=fn', 'application/gzip'))
    const all = await Promise.all([first, ...rest])
    await paused
    expect(all.map((r) => r.status)).toEqual([201, 201, 201, 201, 201])
    expect(containerState).toBe('exited')
  })
})

describe('a restart that fails', () => {
  it('still answers 201 with the files stored, and frees the lifecycle queue for the next call', async () => {
    makeProject()
    await deployFunctionArchive(slug, 'fn', fnTgz('v1'))
    restartFails = true
    const res = await post(fnTgz('v2'), '?name=fn', 'application/gzip')
    expect(res.status).toBe(201)
    // The queue is free: a pause completes and wins.
    await Promise.race([pause(), tick(2000).then(() => Promise.reject(new Error('lifecycle queue stuck')))])
    expect(containerState).toBe('exited')
  })
})

describe('docker/volumes is not a directory', () => {
  it.each([
    ['function archive', () => post(fnTgz('v1'), '?name=fn', 'application/gzip')],
    ['_shared merge', () => post(buildTgz([{ path: 'cors.ts', data: 'export {}\n' }]), '?shared=1', 'application/gzip')],
    ['single-file JSON', () => post(JSON.stringify({ name: 'fn', source: 'export {}\n' }), '', 'application/json')],
  ])('%s: refused, the file is left alone and the error does not leak the data path', async (_label, run) => {
    mkdirSync(dockerPath(), { recursive: true })
    writeFileSync(path.join(dockerPath(), 'volumes'), 'not a dir')
    const res = await run()
    expect(res.status).toBeGreaterThanOrEqual(400)
    expect(JSON.stringify(await res.json())).not.toContain(dataDir)
    expect(readFileSync(path.join(dockerPath(), 'volumes'), 'utf8')).toBe('not a dir')
    expect(commands).toEqual([])
  })
})
