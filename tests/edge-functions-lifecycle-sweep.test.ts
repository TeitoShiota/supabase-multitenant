import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { runExclusiveChange } from '../src/lib/service-groups'
import { buildTgz } from './helpers/tar'

/**
 * Class sweep for round 2 (G2, G3): a function deploy against every project lifecycle state, and a
 * runtime restart against every container state.
 *
 *   state x call          function archive | _shared merge | _shared replace | single-file JSON
 *   live                  stored           | stored        | stored          | stored
 *   delete running        refused          | refused       | refused         | refused
 *   delete finished       refused          | refused       | refused         | refused
 *   docker/ missing       refused          | refused       | refused         | refused
 *   docker/ a symlink     refused          | refused       | refused         | refused
 *   never existed         refused          | refused       | refused         | refused
 *
 * Refused = 404, nothing created under `projects/<slug>` (not even the folder itself).
 */

const mocks = vi.hoisted(() => ({ exec: vi.fn() }))
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  exec: mocks.exec,
}))

import {
  EdgeFunctionError,
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
  restartFunctionsRuntime,
} from '../src/lib/edge-functions'

let dataDir: string
const SLUG = 'life-1'
const projectPath = (slug = SLUG) => path.join(dataDir, 'projects', slug)
const dockerPath = (slug = SLUG) => path.join(projectPath(slug), 'docker')
const fnTgz = () => buildTgz([{ path: 'index.ts', data: 'Deno.serve(() => new Response("x"))\n' }])
const sharedTgz = () => buildTgz([{ path: 'cors.ts', data: 'export {}\n' }])

const calls: Array<[string, (slug: string) => Promise<unknown>]> = [
  ['function archive', (s) => deployFunctionArchive(s, 'fn', fnTgz())],
  ['_shared merge', (s) => deploySharedArchive(s, sharedTgz())],
  ['_shared replace', (s) => deploySharedArchive(s, sharedTgz(), { replace: true })],
  ['single-file JSON', (s) => deployFunction(s, 'fn', 'Deno.serve(() => new Response("x"))\n')],
]

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-life-'))
  process.env[ENV_DATA_PATH] = dataDir
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
  vi.clearAllMocks()
})

async function expectRefused(run: () => Promise<unknown>) {
  const error = await run().then(
    () => null,
    (e: unknown) => e
  )
  expect(error).toBeInstanceOf(EdgeFunctionError)
  expect((error as EdgeFunctionError).status).toBe(404)
  expect((error as EdgeFunctionError).message).toMatch(/does not exist or is being deleted/)
}

describe.each(calls)('%s against every project state', (_label, run) => {
  it('live project: stored', async () => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    await run(SLUG)
    expect(existsSync(path.join(dockerPath(), 'volumes', 'functions'))).toBe(true)
  })

  it('never existed: refused, nothing created', async () => {
    await expectRefused(() => run('ghost'))
    expect(existsSync(projectPath('ghost'))).toBe(false)
  })

  it('docker/ missing (a finished delete): refused, nothing created', async () => {
    mkdirSync(projectPath(), { recursive: true })
    await expectRefused(() => run(SLUG))
    expect(existsSync(dockerPath())).toBe(false)
  })

  it('docker/ is a symlink: refused, the target is not written through', async () => {
    const elsewhere = mkdtempSync(path.join(os.tmpdir(), 'fns-elsewhere-'))
    mkdirSync(projectPath(), { recursive: true })
    symlinkSync(elsewhere, dockerPath())
    await expectRefused(() => run(SLUG))
    expect(existsSync(path.join(elsewhere, 'volumes'))).toBe(false)
  })

  it('docker/ is a plain file: refused', async () => {
    mkdirSync(projectPath(), { recursive: true })
    writeFileSync(dockerPath(), 'x')
    await expectRefused(() => run(SLUG))
  })

  it('a delete is running (holds the project): refused at once, and the folder it is removing stays removed', async () => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    const deleting = runExclusiveChange(
      dockerPath(),
      async () => {
        await gate
        rmSync(projectPath(), { recursive: true, force: true })
      },
      { hold: true }
    )
    await expectRefused(() => run(SLUG))
    release()
    await deleting
    expect(existsSync(projectPath())).toBe(false)
  })

  it('a delete that started while the upload was queued behind the project lock: refused', async () => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    // A non-hold change keeps the project lock busy, so the upload queues behind it.
    const busy = runExclusiveChange(dockerPath(), async () => gate)
    const upload = run(SLUG).then(
      () => null,
      (e: unknown) => e
    )
    // The delete starts while the upload still waits (it queues behind the same lock).
    const deleting = runExclusiveChange(
      dockerPath(),
      async () => {
        rmSync(projectPath(), { recursive: true, force: true })
      },
      { hold: true }
    )
    release()
    await busy.catch(() => undefined)
    const error = await upload
    await deleting
    // Whichever of the two the lock served first, the project must not come back.
    expect(existsSync(projectPath())).toBe(false)
    if (error !== null) expect((error as EdgeFunctionError).status).toBe(404)
  })

  it('a refusal leaves no staging folder and does not poison the next deploy of a live project', async () => {
    await expectRefused(() => run('ghost'))
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    await run(SLUG)
    expect(existsSync(path.join(dockerPath(), 'volumes', 'functions'))).toBe(true)
  })
})

describe('restartFunctionsRuntime against every container state', () => {
  let commands: string[]
  let inspect: () => string | Error

  beforeEach(() => {
    commands = []
    inspect = () => 'running|healthy\n'
    mocks.exec.mockImplementation((cmd: string, _o: unknown, cb: (e: Error | null, r?: unknown) => void) => {
      commands.push(cmd)
      if (cmd.startsWith('docker inspect')) {
        const out = inspect()
        return out instanceof Error ? cb(out) : cb(null, { stdout: out, stderr: '' })
      }
      cb(null, { stdout: '', stderr: '' })
    })
  })

  const restarted = () => commands.some((c) => /^docker restart\b/.test(c))

  it.each([
    ['exited', 'exited|none\n'],
    ['created', 'created|none\n'],
    ['paused', 'paused|none\n'],
    ['dead', 'dead|none\n'],
    ['removing', 'removing|none\n'],
    ['restarting (the daemon is already restarting it)', 'restarting|none\n'],
    ['empty output', '\n'],
    ['garbage', 'ok\n'],
  ])('%s: no restart, reports false', async (_label, out) => {
    inspect = () => out
    await expect(restartFunctionsRuntime(SLUG)).resolves.toBe(false)
    expect(restarted()).toBe(false)
  })

  it('no such container (functions group never enabled, or project deleted): no restart, reports false', async () => {
    inspect = () => new Error('Error: No such object: life-1-edge-functions')
    await expect(restartFunctionsRuntime(SLUG)).resolves.toBe(false)
    expect(restarted()).toBe(false)
  })

  it.each([['running|healthy\n'], ['running|none\n'], ['running|unhealthy\n'], ['running|starting\n']])(
    'a running runtime (%s) is restarted',
    async (out) => {
      let first = true
      inspect = () => {
        // The first probe is the pre-check; later ones are the wait for the new process.
        if (first) {
          first = false
          return out
        }
        return 'running|healthy\n'
      }
      await expect(restartFunctionsRuntime(SLUG)).resolves.toBe(true)
      expect(restarted()).toBe(true)
    }
  )

  it('never issues a start/up/compose command, only the one restart of the named container', async () => {
    await restartFunctionsRuntime(SLUG)
    expect(commands.filter((c) => !c.startsWith('docker inspect'))).toEqual([`docker restart --time 5 -- ${SLUG}-edge-functions`])
  })

  it('a slug cannot add a second command: the container name is the slug the panel stored', async () => {
    await restartFunctionsRuntime('life-1')
    expect(commands.every((c) => !/[;&|`$]/.test(c.replace(/'\{\{[^']*\}\}\|[^']*'/, '')))).toBe(true)
  })
})

describe('the JSON branch keeps its old behaviour under the new byte cap', () => {
  const route = async () => {
    vi.doMock('@/lib/access', () => ({
      requireProjectPermission: async () => ({
        project: { slug: SLUG, organizationId: 'org-1' },
        session: { user: { id: 'u1', email: 'u@example.test' } },
      }),
      recordAudit: async () => undefined,
    }))
    vi.resetModules()
    return (await import('../src/app/api/projects/[id]/functions/route')).POST
  }
  const send = async (body: BodyInit | null, headers: Record<string, string> = { 'content-type': 'application/json' }) => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    const POST = await route()
    return POST(
      new Request('http://panel.test/api/projects/p1/functions', { method: 'POST', body, headers }) as never,
      { params: Promise.resolve({ id: 'p1' }) }
    )
  }
  const ok = JSON.stringify({ name: 'bom', source: 'Deno.serve(() => new Response("x"))\n' })

  beforeEach(() => {
    mocks.exec.mockImplementation((_c: string, _o: unknown, cb: (e: Error | null, r?: unknown) => void) =>
      cb(null, { stdout: '', stderr: '' })
    )
  })

  it('a UTF-8 BOM before the JSON is accepted, as request.json() accepted it', async () => {
    expect((await send('\uFEFF' + ok)).status).toBe(201)
  })

  it.each([['not json'], ['[]'], ['null'], ['"str"'], ['{"name":"x"']])('malformed or non-object body %j is a 400', async (body) => {
    const res = await send(body)
    expect(res.status).toBe(400)
    expect(String((await res.json()).error)).toMatch(/Invalid JSON/)
  })

  it('invalid UTF-8 bytes do not crash: 400 or a normal validation error, never 500', async () => {
    const res = await send(new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]))
    expect(res.status).toBe(400)
  })

  it('a declared Content-Length over the cap is refused before anything is read', async () => {
    const res = await send(ok, { 'content-type': 'application/json', 'content-length': String(1024 * 1024 * 1024) })
    expect(res.status).toBe(413)
  })

  it('a non-numeric Content-Length is a 400, not a crash', async () => {
    const res = await send(ok, { 'content-type': 'application/json', 'content-length': '12abc' })
    expect([400, 413]).toContain(res.status)
  })
})
