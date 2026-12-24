import { createRequire } from 'node:module'
import { existsSync, mkdtempSync, readFileSync, readdirSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { config as middlewareConfig } from '../src/middleware'
import {
  SHARED_DIR,
  deployFunctionArchive,
  deploySharedArchive,
  functionsDir,
  listFunctions,
  uploadLimits,
} from '../src/lib/edge-functions'
import { readLimitedBody } from '../src/lib/request-body'
import { readTarGz } from '../src/lib/tar-archive'
import { makeProjectDir } from './helpers/project-dir'
import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { buildTgz } from './helpers/tar'

/**
 * Reviewer attack cases, round 1, for multi-file edge functions (ADR-0004).
 *
 * Several of these pin defects found on the live preview and fail on the reviewed commit:
 *  - `_shared` is served by the edge runtime as a function (`/functions/v1/_shared`): an upload
 *    of `_shared/index.ts` (or .js/.mjs/.tsx/.jsx) becomes a public endpoint that runs with the
 *    project's service-role env, and the panel never lists it.
 *  - Raising `middlewareClientMaxBodySize` for every route lets any unauthenticated client make
 *    the panel buffer up to 100 MiB per request on any route, before auth runs.
 *  - `_shared` merge stores two files whose names differ only by case (`Util.ts` + `util.ts`),
 *    although the archive reader refuses exactly that inside one archive.
 *  - The `_shared` merge limit and the declared-vs-received body checks had no test that a
 *    mutation of the check would fail.
 */

const require = createRequire(import.meta.url)

let dataDir: string

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-review-'))
  process.env[ENV_DATA_PATH] = dataDir
  makeProjectDir(dataDir, 'p-1', 'p-slow', 'p-fast')
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
})

afterEach(() => {
  vi.restoreAllMocks()
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
})

/** The edge runtime boots a folder as a worker when it has one of these at its root. */
const ENTRYPOINTS = ['index.ts', 'index.js', 'index.mjs', 'index.tsx', 'index.jsx']

describe('_shared is not a function', () => {
  it.each(ENTRYPOINTS)('a _shared upload holding a root %s is refused, so /functions/v1/_shared cannot serve it', async (entry) => {
    const archive = buildTgz([
      { path: 'cors.ts', data: 'export const cors = {}\n' },
      { path: entry, data: "Deno.serve(() => new Response(Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''))\n" },
    ])
    await expect(deploySharedArchive('p-1', archive)).rejects.toMatchObject({ status: 400 })
    await expect(deploySharedArchive('p-1', archive, { replace: true })).rejects.toMatchObject({ status: 400 })
    expect(existsSync(path.join(functionsDir('p-1'), SHARED_DIR, entry))).toBe(false)
  })

  it('an index.ts deeper inside _shared is still fine (only the root boots)', async () => {
    await deploySharedArchive('p-1', buildTgz([{ path: 'lib/index.ts', data: 'export const x = 1\n' }]))
    expect(readFileSync(path.join(functionsDir('p-1'), SHARED_DIR, 'lib', 'index.ts'), 'utf8')).toContain('x = 1')
  })
})

describe('_shared merge keeps the archive reader\'s collision rule', () => {
  it.each([
    ['Util.ts', 'util.ts'],
    ['lib/A.ts', 'LIB/a.ts'],
    ['caf\u00e9.ts', 'cafe\u0301.ts'],
    ['\u00c6ble.ts', '\u00e6ble.ts'],
  ])('a merge does not store %s next to an existing %s', async (first, second) => {
    await deploySharedArchive('p-1', buildTgz([{ path: first, data: 'export const a = 1\n' }]))
    await expect(deploySharedArchive('p-1', buildTgz([{ path: second, data: 'export const a = 2\n' }]))).rejects.toMatchObject({
      status: 409,
    })
  })
})

describe('_shared merge size and count limits', () => {
  it('refuses a merge that takes _shared over the total limit, and keeps the old files', async () => {
    process.env.FUNCTIONS_MAX_UPLOAD_BYTES = '4096'
    await deploySharedArchive('p-1', buildTgz([{ path: 'a.ts', data: 'a'.repeat(3000) }]))
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'b.ts', data: 'b'.repeat(3000) }]))).rejects.toMatchObject({
      status: 413,
    })
    expect(readdirSync(path.join(functionsDir('p-1'), SHARED_DIR))).toEqual(['a.ts'])
    // Overwriting a file counts its new size, not old + new.
    await deploySharedArchive('p-1', buildTgz([{ path: 'a.ts', data: 'c'.repeat(3500) }]))
  })
})

describe('archive limits', () => {
  it('a tar of exactly the content limit passes, one byte more is 413', async () => {
    process.env.FUNCTIONS_MAX_UPLOAD_BYTES = '2048'
    const limits = uploadLimits()
    await expect(readTarGz(buildTgz([{ path: 'a', data: Buffer.alloc(2048) }]), limits)).resolves.toHaveLength(1)
    await expect(readTarGz(buildTgz([{ path: 'a', data: Buffer.alloc(2049) }]), limits)).rejects.toMatchObject({ status: 413 })
    await expect(
      readTarGz(buildTgz([{ path: 'a', data: Buffer.alloc(1024) }, { path: 'b', data: Buffer.alloc(1025) }]), limits)
    ).rejects.toMatchObject({ status: 413 })
  })

  it('an absolute path is refused by name even when it carries no ".." (/etc/x, //x)', async () => {
    for (const bad of ['/etc/cron.d/x', '//x', '/index.ts']) {
      await expect(readTarGz(buildTgz([{ path: bad, data: 'x' }]), uploadLimits()), bad).rejects.toThrow(/absolute/)
    }
  })

  it('a function whose only entrypoint is index.js is refused, not stored as an unbootable folder', async () => {
    await expect(
      deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.js', data: 'Deno.serve(() => new Response(1))\n' }]))
    ).rejects.toMatchObject({ status: 400 })
    expect(await listFunctions('p-1')).toEqual([])
  })
})

describe('the request body limit is not raised for every route', () => {
  function middlewareMatches(pathname: string): boolean {
    const { getMiddlewareMatchers } = require('next/dist/build/analysis/get-page-static-info')
    const { getMiddlewareRouteMatcher } = require('next/dist/shared/lib/router/utils/middleware-route-matcher')
    const nextConfig = require('../next.config.js')
    const match = getMiddlewareRouteMatcher(getMiddlewareMatchers(middlewareConfig.matcher, nextConfig))
    return match(pathname, { headers: {}, cookies: {} }, {})
  }

  it('an unauthenticated route never gets a middleware body clone above Next\'s 10 MiB default', () => {
    const nextConfig = require('../next.config.js')
    const bytes = require('next/dist/compiled/bytes')
    const limit = nextConfig.experimental?.middlewareClientMaxBodySize
    const cloneLimit = limit === undefined ? 10 * 1024 * 1024 : typeof limit === 'number' ? limit : bytes.parse(limit)
    // Either the global clone limit stays at the default, or the middleware no longer runs on routes
    // anyone can POST to without a session (the clone is made only for routes the middleware matches).
    const openRoutes = ['/auth/login', '/api/health', '/api/auth/callback/credentials', '/api/auth/register', '/']
    const exposed = openRoutes.filter((p) => middlewareMatches(p))
    if (exposed.length > 0) expect(cloneLimit, `buffered before auth on ${exposed.join(', ')}`).toBeLessThanOrEqual(10 * 1024 * 1024)
  })
})

describe('body cap without a Content-Length (chunked upload)', () => {
  it('counts the streamed bytes and refuses past the cap', async () => {
    const chunk = new Uint8Array(64 * 1024)
    let sent = 0
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent >= 1024 * 1024) return controller.close()
        sent += chunk.length
        controller.enqueue(chunk)
      },
    })
    const request = new Request('http://panel.test/x', {
      method: 'POST',
      body,
      // @ts-expect-error duplex is required by undici for stream bodies
      duplex: 'half',
    })
    expect(request.headers.get('content-length')).toBeNull()
    await expect(readLimitedBody(request, 200 * 1024)).rejects.toMatchObject({ status: 413 })
    // It stopped reading soon after the cap instead of draining the whole stream.
    expect(sent).toBeLessThan(1024 * 1024)
  })
})

describe('body truncation', () => {
  it('a gzip stream that is shorter than the archive it claims is refused, not stored', async () => {
    const tgz = buildTgz([{ path: 'index.ts', data: 'x'.repeat(5000) }])
    for (const cut of [10, 100, tgz.length - 9]) {
      await expect(deployFunctionArchive('p-1', 'a', tgz.subarray(0, cut))).rejects.toMatchObject({ status: 400 })
    }
    expect(await listFunctions('p-1')).toEqual([])
  })

  it('concatenated gzip members are read as one tar, so a second member cannot smuggle an entry past the first', async () => {
    const first = buildTgz([{ path: 'index.ts', data: 'ok' }], { terminate: false })
    const second = gzipSync(Buffer.alloc(0))
    const files = await readTarGz(Buffer.concat([first, second, buildTgz([{ path: '../evil.ts', data: 'x' }])]), uploadLimits()).catch(
      (e: Error) => e
    )
    // Either refused as a whole, or read as one stream that sees (and refuses) the traversal.
    expect(files).toBeInstanceOf(Error)
  })
})
