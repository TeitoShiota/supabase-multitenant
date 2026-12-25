import { mkdtempSync, readFileSync, readdirSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { gzipSync } from 'node:zlib'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { functionsDir } from '../src/lib/edge-functions'
import { makeProjectDir } from './helpers/project-dir'
import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { buildTgz } from './helpers/tar'

const mocks = vi.hoisted(() => ({
  requireProjectPermission: vi.fn(),
  recordAudit: vi.fn(async () => undefined),
  restart: vi.fn(async () => true),
}))

vi.mock('@/lib/access', () => ({
  requireProjectPermission: mocks.requireProjectPermission,
  recordAudit: mocks.recordAudit,
}))
vi.mock('@/lib/edge-functions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/edge-functions')>()),
  restartFunctionsRuntime: mocks.restart,
}))

import { GET, POST } from '../src/app/api/projects/[id]/functions/route'

let dataDir: string
const SLUG = 'proj-a'

function allowed(slug = SLUG) {
  mocks.requireProjectPermission.mockResolvedValue({
    project: { slug, organizationId: 'org-1' },
    session: { user: { id: 'u1', email: 'u@example.test' } },
  })
}

function post(body: Uint8Array | string | null, query = '', headers: Record<string, string> = {}) {
  return POST(
    new Request(`http://panel.test/api/projects/p1/functions${query}`, {
      method: 'POST',
      body: typeof body === 'string' || body === null ? body : new Uint8Array(body),
      headers: { 'content-type': 'application/gzip', ...headers },
      // @ts-expect-error duplex is required by undici for stream bodies, ignored otherwise
      duplex: 'half',
    }) as never,
    { params: Promise.resolve({ id: 'p1' }) }
  )
}

/** The error text of a response. A bare status is not enough: base answers 400 "Invalid JSON" to every gzip body. */
async function reason(res: Response): Promise<string> {
  return String(((await res.json()) as { error?: unknown }).error)
}

const CORS = 'export const cors = {}\n'
const HELLO = "import { cors } from '../_shared/cors.ts'\nDeno.serve(() => new Response('x', { headers: cors }))\n"

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-route-'))
  process.env[ENV_DATA_PATH] = dataDir
  makeProjectDir(dataDir, SLUG)
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
  vi.clearAllMocks()
  allowed()
})

const fnDir = () => functionsDir(SLUG)

describe('POST /functions with a tar.gz', () => {
  it('deploys _shared, then a function importing ../_shared/cors.ts', async () => {
    const shared = await post(buildTgz([{ path: 'cors.ts', data: CORS }]), '?shared=1')
    expect(shared.status).toBe(201)
    expect((await shared.json()).shared).toMatchObject({ files: 1, totalFiles: 1, replaced: false, mode: 'merge' })

    const fn = await post(buildTgz([{ path: 'index.ts', data: HELLO }, { path: 'lib/x.ts', data: 'x' }]), '?name=hello')
    expect(fn.status).toBe(201)
    expect((await fn.json()).function).toMatchObject({ name: 'hello', files: 2, replaced: false })
    expect(readFileSync(path.resolve(fnDir(), 'hello', '../_shared/cors.ts'), 'utf8')).toBe(CORS)
    expect(mocks.restart).not.toHaveBeenCalled()

    const list = await (await GET(new Request('http://panel.test/x') as never, { params: Promise.resolve({ id: 'p1' }) })).json()
    expect(list.functions.map((f: { name: string }) => f.name)).toEqual(['hello'])
    expect(list.shared).toMatchObject({ files: 1 })
    expect(list.maxUploadBytes).toBe(20 * 1024 * 1024)
    expect(mocks.recordAudit.mock.calls.map((c) => (c as unknown as [{ action: string }])[0].action)).toEqual([
      'project.function.shared.deploy',
      'project.function.deploy',
    ])
  })

  it('restarts the runtime when something was replaced, for functions and for _shared', async () => {
    await post(buildTgz([{ path: 'index.ts', data: 'v1' }]), '?name=hello')
    expect(mocks.restart).not.toHaveBeenCalled()
    await post(buildTgz([{ path: 'index.ts', data: 'v2' }]), '?name=hello')
    expect(mocks.restart).toHaveBeenCalledTimes(1)
    await post(buildTgz([{ path: 'a.ts', data: 'a' }]), '?shared=1')
    expect(mocks.restart).toHaveBeenCalledTimes(1)
    await post(buildTgz([{ path: 'b.ts', data: 'b' }]), '?shared=1')
    expect(mocks.restart).toHaveBeenCalledTimes(2)
  })

  it('rejects traversal in the archive with 400 and writes nothing', async () => {
    for (const bad of ['../../evil.ts', '../_shared/evil.ts']) {
      const res = await post(buildTgz([{ path: 'index.ts', data: 'x' }, { path: bad, data: 'evil' }]), '?name=hello')
      expect(res.status, bad).toBe(400)
      expect((await res.json()).error).toMatch(/Unsafe path/)
    }
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
    expect(mocks.recordAudit).not.toHaveBeenCalled()
  })

  it('keeps the single-file JSON path working, with and without a charset', async () => {
    for (const type of ['application/json', 'application/json; charset=utf-8']) {
      const res = await post(JSON.stringify({ name: 'solo', source: 'Deno.serve(() => new Response("1"))' }), '', {
        'content-type': type,
      })
      expect(res.status, type).toBe(201)
    }
    // Pre-existing behaviour: no Content-Type at all still parses as JSON.
    const bare = await POST(
      new Request('http://panel.test/api/projects/p1/functions', {
        method: 'POST',
        body: JSON.stringify({ name: 'bare', source: 'x' }),
        headers: { 'content-type': '' },
      }) as never,
      { params: Promise.resolve({ id: 'p1' }) }
    )
    expect(bare.status).toBe(201)
    expect(readFileSync(path.join(fnDir(), 'solo', 'index.ts'), 'utf8')).toContain('"1"')
  })

  it('refuses malformed, repeated, conflicting and unknown query parameters', async () => {
    const tgz = buildTgz([{ path: 'index.ts', data: 'x' }])
    for (const [query, why] of [
      ['', /Send \?name=<function> for a function folder or \?shared=1/],
      ['?name=a&name=b', /"name" was given more than once/],
      ['?name=a&shared=1', /either \?name=<function> or \?shared=1, not both/],
      ['?shared=1&shared=1', /"shared" was given more than once/],
      ['?shared=yes', /"shared" must be 1 or 0/],
      ['?name=a&replace=1', /`replace` only applies to \?shared=1/],
      ['?name=a&x=1', /Unknown query parameter "x"/],
      ['?shared=1&replace=maybe', /"replace" must be 1 or 0/],
      ['?name=', /Function names use lowercase letters/],
      ['?name=_shared', /Function names use lowercase letters/],
      ['?name=..%2F_shared', /Function names use lowercase letters/],
      ['?name=Hello', /Function names use lowercase letters/],
    ] as Array<[string, RegExp]>) {
      const res = await post(tgz, query)
      expect(res.status, query).toBe(400)
      expect(await reason(res), query).toMatch(why)
    }
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
  })

  it('enforces the size limit with 413, from Content-Length and from the stream', async () => {
    process.env.FUNCTIONS_MAX_UPLOAD_BYTES = '2048'
    const big = buildTgz([{ path: 'index.ts', data: 'x'.repeat(10_000) }])
    // An honest (small) archive of incompressible data, over the *uncompressed* limit:
    const noisy = Buffer.alloc(3000)
    for (let i = 0; i < noisy.length; i++) noisy[i] = (i * 7919 + (i >> 3)) & 0xff
    const tooBig = await post(buildTgz([{ path: 'index.ts', data: noisy }]), '?name=a')
    expect(tooBig.status).toBe(413)
    expect(await reason(tooBig)).toMatch(/larger than|over the .*limit|exceed/i)
    const bigRes = await post(big, '?name=a')
    expect(bigRes.status).toBe(413)
    expect(await reason(bigRes)).toMatch(/larger than|over the .*limit|exceed/i)
    // Body far above the cap with a lying small Content-Length: the stream count catches it.
    const huge = gzipSync(Buffer.alloc(300 * 1024 * 1024))
    expect(huge.length).toBeLessThan(1024 * 1024)
    const bomb = await post(huge, '?name=a', { 'content-length': String(huge.length) })
    expect(bomb.status).toBe(413)
    expect(await reason(bomb)).toMatch(/larger than|over the .*limit|exceed/i)
    // A declared length over the cap is refused before the body is read.
    const res = await post(new Uint8Array(10), '?name=a', { 'content-length': String(500 * 1024 * 1024) })
    expect(res.status).toBe(413)
    expect(await reason(res)).toMatch(/Upload is larger than \d+ KiB/)
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
  })

  it('refuses an empty body, a non-gzip body and a truncated archive', async () => {
    const empty = await post(new Uint8Array(0), '?name=a')
    expect(empty.status).toBe(400)
    expect(await reason(empty)).toMatch(/no body|upload is empty/i)
    const plain = await post(Buffer.from('plain text'), '?name=a')
    expect(plain.status).toBe(400)
    expect(await reason(plain)).toMatch(/not a valid \.tar\.gz/)
    const tgz = buildTgz([{ path: 'index.ts', data: 'x'.repeat(4000) }])
    const cut = await post(tgz.subarray(0, tgz.length - 15), '?name=a')
    expect(cut.status).toBe(400)
    expect(await reason(cut)).toMatch(/not a valid \.tar\.gz/)
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
  })

  it('a body cut short of its Content-Length is refused, not stored as a smaller archive', async () => {
    const tgz = buildTgz([{ path: 'index.ts', data: 'x' }])
    const res = await post(tgz, '?name=a', { 'content-length': String(tgz.length + 100) })
    expect(res.status).toBe(400)
    expect(await reason(res)).toMatch(/cut off: \d+ of \d+ bytes arrived/)
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
  })

  it('does not leak a path or a stack trace on an internal error', async () => {
    mocks.restart.mockRejectedValueOnce(new Error(`boom at ${dataDir}/secret/path`))
    await post(buildTgz([{ path: 'index.ts', data: 'v1' }]), '?name=hello')
    const res = await post(buildTgz([{ path: 'index.ts', data: 'v2' }]), '?name=hello')
    expect(res.status).toBe(500)
    const body = JSON.stringify(await res.json())
    expect(body).not.toContain(dataDir)
    expect(body).not.toMatch(/boom|secret\/path/)
  })
})

describe('authorisation', () => {
  it('returns the access check\'s response, and reads no body, when the caller is not allowed', async () => {
    for (const status of [401, 403, 404]) {
      mocks.requireProjectPermission.mockResolvedValue({ response: new Response(JSON.stringify({ error: 'no' }), { status }) })
      const res = await post(buildTgz([{ path: 'index.ts', data: 'x' }]), '?name=a')
      expect(res.status).toBe(status)
    }
    expect(readdirSync(path.join(dataDir, 'projects', SLUG, 'docker'))).toEqual(['volumes'])
    // Deploy permission, never read, is what an upload needs.
    expect(mocks.requireProjectPermission.mock.calls.every((c) => c[2] === 'project:deploy')).toBe(true)
  })

  it('writes under the slug of the project the caller was authorised for, whatever the archive says', async () => {
    allowed('proj-b')
    makeProjectDir(dataDir, 'proj-b')
    await post(buildTgz([{ path: 'index.ts', data: 'x' }, { path: 'proj-a/index.ts', data: 'other' }]), '?name=hello')
    expect(readdirSync(path.join(dataDir, 'projects')).sort()).toEqual(['proj-a', 'proj-b'])
    expect(readdirSync(path.join(dataDir, 'projects', 'proj-a', 'docker'))).toEqual(['volumes'])
    expect(readdirSync(path.join(functionsDir('proj-b'), 'hello')).sort()).toEqual(['index.ts', 'proj-a'])
  })
})
