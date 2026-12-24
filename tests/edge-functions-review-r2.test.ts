import { existsSync, mkdtempSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { buildTgz } from './helpers/tar'

/**
 * Reviewer attack cases, round 2, for multi-file edge functions (ADR-0004).
 *
 * Found on a live preview of the round-2 commit (panel image built from it, real edge runtime):
 *  - Taking the upload route out of the middleware also took away the only cap its JSON branch had
 *    (Next's 10 MiB middleware clone). `request.json()` reads any size: three 1000 MiB JSON or
 *    text/plain bodies held open pushed the panel from 77 MiB to 3.3 GiB. Every body this route
 *    reads must be capped while it streams, whatever the content type.
 *  - A function folder is written into a project whatever state the project is in. An upload whose
 *    body finished after the project was deleted answered 201 and recreated
 *    `projects/<slug>/docker/volumes/functions/<name>` for a project that no longer exists.
 *  - A replace "restarts" the edge runtime with `docker restart`, which STARTS a stopped container:
 *    a replace into a paused project, or one whose functions group is disabled, brought the edge
 *    runtime back up (live: exited -> running while the project's db stayed exited).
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
import {
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
  restartFunctionsRuntime,
} from '../src/lib/edge-functions'

let dataDir: string
const SLUG = 'proj-r2'
const MiB = 1024 * 1024

/** Every command the code under test handed to the shell. */
let commands: string[]
/** What `docker inspect` reports for the edge runtime container. */
let containerState: string

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-review-r2-'))
  process.env[ENV_DATA_PATH] = dataDir
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
  vi.clearAllMocks()
  mocks.requireProjectPermission.mockResolvedValue({
    project: { slug: SLUG, organizationId: 'org-1' },
    session: { user: { id: 'u1', email: 'u@example.test' } },
  })
  commands = []
  containerState = 'running'
  mocks.exec.mockImplementation((cmd: string, _opts: unknown, cb: (e: Error | null, r?: unknown) => void) => {
    commands.push(cmd)
    // Like the real daemon: `docker restart` / `docker start` leave the container running.
    if (/^docker\s+(re)?start\b/.test(cmd)) containerState = 'running'
    const stdout = cmd.startsWith('docker inspect') ? `${containerState}|none\n` : ''
    cb(null, { stdout, stderr: '' })
  })
})

/** The project exists on disk the way createProject leaves it. */
async function makeProject(slug = SLUG) {
  const { mkdirSync } = await import('node:fs')
  mkdirSync(path.join(dataDir, 'projects', slug, 'docker', 'volumes', 'functions', 'main'), { recursive: true })
}

/**
 * A request whose body is `prefix` followed by `total - prefix` bytes of `a`, produced lazily, with
 * a counter of how many bytes the route actually pulled. No Content-Length (chunked upload).
 */
function streamingPost(contentType: string | null, prefix: string, total: number) {
  const head = Buffer.from(prefix)
  let sent = 0
  const counter = { pulled: 0 }
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent >= total) return controller.close()
      const size = Math.min(MiB, total - sent)
      const chunk = Buffer.alloc(size, 0x61)
      if (sent < head.length) head.copy(chunk, 0, sent, Math.min(head.length, sent + size))
      sent += size
      counter.pulled = sent
      controller.enqueue(new Uint8Array(chunk))
    },
  })
  const headers: Record<string, string> = {}
  if (contentType !== null) headers['content-type'] = contentType
  const res = POST(
    new Request('http://panel.test/api/projects/p1/functions', {
      method: 'POST',
      body,
      headers,
      // @ts-expect-error duplex is required by undici for stream bodies
      duplex: 'half',
    }) as never,
    { params: Promise.resolve({ id: 'p1' }) }
  )
  return { res, counter }
}

describe('every body the upload route reads is capped while it streams', () => {
  it.each([['application/json'], ['application/json; charset=utf-8'], ['text/plain'], [null]])(
    'a 64 MiB body with content type %s is refused with 413 after reading a bounded amount',
    async (contentType) => {
      await makeProject()
      const { res, counter } = streamingPost(contentType, '{"name":"big","source":"', 64 * MiB)
      const response = await res
      // Base capped this route at Next's 10 MiB middleware clone; the route must not read much more
      // (a stream may prefetch a chunk or two past the cap before it is cancelled).
      expect(counter.pulled).toBeLessThanOrEqual(12 * MiB)
      expect(response.status).toBe(413)
      expect(String((await response.json()).error)).toMatch(/larger|too large|limit/i)
      expect(existsSync(path.join(dataDir, 'projects', SLUG, 'docker', 'volumes', 'functions', 'big'))).toBe(false)
    },
    30_000
  )

  it('the cap still fits the largest valid single file: 512 KiB that JSON escapes as \\u0001 (3 MiB of JSON) deploys', async () => {
    await makeProject()
    const source = 'x' + '\u0001'.repeat(512 * 1024 - 1)
    const json = JSON.stringify({ name: 'escaped', source })
    expect(Buffer.byteLength(json)).toBeGreaterThan(3 * MiB)
    const { res } = streamingPost('application/json', json, Buffer.byteLength(json))
    const response = await res
    expect(response.status).toBe(201)
  })
})

describe('deploys never recreate a project that is gone', () => {
  const archive = () => buildTgz([{ path: 'index.ts', data: 'Deno.serve(() => new Response("late"))\n' }])
  const cases: Array<[string, () => Promise<unknown>]> = [
    ['function archive', () => deployFunctionArchive('gone-1', 'late', archive())],
    ['_shared merge', () => deploySharedArchive('gone-1', buildTgz([{ path: 'cors.ts', data: 'export {}\n' }]))],
    [
      '_shared replace',
      () => deploySharedArchive('gone-1', buildTgz([{ path: 'cors.ts', data: 'export {}\n' }]), { replace: true }),
    ],
    ['single-file JSON', () => deployFunction('gone-1', 'late', 'Deno.serve(() => new Response("late"))\n')],
  ]
  it.each(cases)('a %s into a deleted project is refused and writes nothing', async (_label, run) => {
    await expect(run()).rejects.toBeTruthy()
    expect(existsSync(path.join(dataDir, 'projects', 'gone-1'))).toBe(false)
  })

  it('the route answers a late upload for a deleted project with an error, not 201, and writes nothing', async () => {
    mocks.requireProjectPermission.mockResolvedValue({
      project: { slug: 'gone-2', organizationId: 'org-1' },
      session: { user: { id: 'u1', email: 'u@example.test' } },
    })
    const res = await POST(
      new Request('http://panel.test/api/projects/p1/functions?name=late', {
        method: 'POST',
        body: new Uint8Array(archive()),
        headers: { 'content-type': 'application/gzip' },
      }) as never,
      { params: Promise.resolve({ id: 'p1' }) }
    )
    expect(res.status).toBeGreaterThanOrEqual(400)
    expect(res.status).toBeLessThan(500)
    expect(existsSync(path.join(dataDir, 'projects', 'gone-2'))).toBe(false)
  })
})

describe('a replace never starts a stopped edge runtime', () => {
  it.each([['exited'], ['created'], ['paused']])(
    'container state %s (project paused, or functions group disabled): no command starts it',
    async (state) => {
      containerState = state
      await restartFunctionsRuntime(SLUG)
      expect(commands.some((c) => /\bdocker\s+(re)?start\b|\bcompose\b.*\b(up|start|restart)\b/.test(c))).toBe(false)
    }
  )

  it('a running edge runtime is still restarted, so a replaced function serves its new code', async () => {
    containerState = 'running'
    await restartFunctionsRuntime(SLUG)
    expect(commands.some((c) => /\bdocker\s+restart\b/.test(c) && c.includes(`${SLUG}-edge-functions`))).toBe(true)
  })

  it('an archive replace into a paused project stores the files and leaves the runtime stopped', async () => {
    await makeProject()
    await deployFunctionArchive(SLUG, 'hello', buildTgz([{ path: 'index.ts', data: 'Deno.serve(() => new Response("1"))\n' }]))
    containerState = 'exited'
    const res = await POST(
      new Request('http://panel.test/api/projects/p1/functions?name=hello', {
        method: 'POST',
        body: new Uint8Array(buildTgz([{ path: 'index.ts', data: 'Deno.serve(() => new Response("2"))\n' }])),
        headers: { 'content-type': 'application/gzip' },
      }) as never,
      { params: Promise.resolve({ id: 'p1' }) }
    )
    expect(res.status).toBe(201)
    expect(commands.some((c) => /\bdocker\s+(re)?start\b/.test(c))).toBe(false)
  })
})
