import { createRequire } from 'node:module'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { beforeEach, describe, expect, it } from 'vitest'

import { config as middlewareConfig } from '../src/middleware'
import { SHARED_DIR, deploySharedArchive, functionsDir } from '../src/lib/edge-functions'
import { makeProjectDir } from './helpers/project-dir'
import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { buildTgz } from './helpers/tar'

/**
 * Class sweep for review round 1 (F1-F3): every route shape against the middleware matcher, and
 * every way a root entrypoint or a case/Unicode twin can already sit in `_shared`.
 */

const require = createRequire(import.meta.url)

let dataDir: string

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-r1fix-'))
  process.env[ENV_DATA_PATH] = dataDir
  makeProjectDir(dataDir, 'p-1', 'p-slow', 'p-fast')
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
})

describe('middleware matcher: only the upload route skips the body clone', () => {
  const GATEWAY = { 'x-studio-gateway': '/gateway/studio/demo' }

  function matches(pathname: string, headers: Record<string, string> = {}): boolean {
    const { getMiddlewareMatchers } = require('next/dist/build/analysis/get-page-static-info')
    const { getMiddlewareRouteMatcher } = require('next/dist/shared/lib/router/utils/middleware-route-matcher')
    const nextConfig = require('../next.config.js')
    const match = getMiddlewareRouteMatcher(getMiddlewareMatchers(middlewareConfig.matcher, nextConfig))
    return match(pathname, { headers, cookies: {} }, {})
  }

  it.each(['/api/projects/abc/functions', '/api/projects/abc/functions/'])('%s skips the middleware without the gateway header', (p) => {
    expect(matches(p)).toBe(false)
  })

  it.each(['/api/projects/abc/functions', '/api/projects/abc/functions/'])('%s is still rewritten on a Studio host', (p) => {
    expect(matches(p, GATEWAY)).toBe(true)
  })

  it.each([
    '/',
    '/auth/login',
    '/api/health',
    '/api/projects',
    '/api/projects/abc',
    '/api/projects/abc/functions/env',
    '/api/projects/abc/functions/hello',
    '/api/projects/abc/services',
    '/api/projects/a/b/functions',
    '/dashboard',
    '/gateway/studio/demo',
  ])('%s keeps going through the middleware', (p) => {
    expect(matches(p)).toBe(true)
  })

  it('the global clone limit is not raised', () => {
    const nextConfig = require('../next.config.js')
    expect(nextConfig.experimental?.middlewareClientMaxBodySize).toBeUndefined()
  })
})

describe('_shared that already holds something the new rules refuse', () => {
  const shared = () => path.join(functionsDir('p-1'), SHARED_DIR)

  function plant(rel: string, data = 'export const x = 1\n') {
    const full = path.join(shared(), ...rel.split('/'))
    mkdirSync(path.dirname(full), { recursive: true })
    writeFileSync(full, data)
  }

  it.each(['index.ts', 'index.js', 'index.mjs', 'index.tsx', 'index.jsx'])(
    'a stored root %s blocks a merge (409) and a replace clears it',
    async (entry) => {
      plant(entry, "Deno.serve(() => new Response('public'))\n")
      await expect(deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: 'export const c = 1\n' }]))).rejects.toMatchObject({
        status: 409,
      })
      expect(existsSync(path.join(shared(), entry))).toBe(true)
      expect(existsSync(path.join(shared(), 'cors.ts'))).toBe(false)

      await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: 'export const c = 1\n' }]), { replace: true })
      expect(readdirSync(shared())).toEqual(['cors.ts'])
    }
  )

  it('a stored twin differing in a parent directory name blocks a deeper file (409), nothing changes', async () => {
    plant('Lib/a.ts')
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'lib/b.ts', data: 'x' }]))).rejects.toMatchObject({ status: 409 })
    expect(readdirSync(shared())).toEqual(['Lib'])
    expect(readdirSync(path.join(shared(), 'Lib'))).toEqual(['a.ts'])
  })

  it('re-uploading the same spelling is an overwrite, not a collision', async () => {
    plant('Lib/a.ts', 'old')
    await deploySharedArchive('p-1', buildTgz([{ path: 'Lib/a.ts', data: 'new' }]))
    expect(readFileSync(path.join(shared(), 'Lib', 'a.ts'), 'utf8')).toBe('new')
  })

  it('a replace is not blocked by stored twins (it starts empty)', async () => {
    plant('Util.ts')
    await deploySharedArchive('p-1', buildTgz([{ path: 'util.ts', data: 'x' }]), { replace: true })
    expect(readdirSync(shared())).toEqual(['util.ts'])
  })

  it('a deeper index.ts is fine, even next to a stored one', async () => {
    plant('lib/index.ts')
    await deploySharedArchive('p-1', buildTgz([{ path: 'other/index.ts', data: 'x' }]))
    expect(readdirSync(shared()).sort()).toEqual(['lib', 'other'])
  })
})
