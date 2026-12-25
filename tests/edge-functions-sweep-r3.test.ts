import { existsSync, mkdirSync, mkdtempSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { beforeEach, describe, expect, it } from 'vitest'

import {
  EdgeFunctionError,
  deleteFunction,
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
} from '../src/lib/edge-functions'
import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import { runExclusiveChange } from '../src/lib/service-groups'
import { buildTgz } from './helpers/tar'

/**
 * Class sweep for round 3 (H1, H2): the restart hook runs inside the project's lifecycle slot, and
 * no deploy path creates anything at or above docker/volumes.
 */

let dataDir: string
const SLUG = 'sweep-r3'
const projectPath = () => path.join(dataDir, 'projects', SLUG)
const dockerPath = () => path.join(projectPath(), 'docker')
const fnTgz = () => buildTgz([{ path: 'index.ts', data: 'Deno.serve(() => new Response("x"))\n' }])
const sharedTgz = () => buildTgz([{ path: 'cors.ts', data: 'export {}\n' }])

const writes: Array<[string, () => Promise<unknown>]> = [
  ['function archive', () => deployFunctionArchive(SLUG, 'fn', fnTgz())],
  ['_shared merge', () => deploySharedArchive(SLUG, sharedTgz())],
  ['_shared replace', () => deploySharedArchive(SLUG, sharedTgz(), { replace: true })],
  ['single-file JSON', () => deployFunction(SLUG, 'fn', 'Deno.serve(() => new Response("x"))\n')],
]

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-sweep-r3-'))
  process.env[ENV_DATA_PATH] = dataDir
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
})

describe.each(writes)('%s with docker/ present but docker/volumes missing', (_label, run) => {
  it('is a 404 and creates nothing below docker/', async () => {
    mkdirSync(dockerPath(), { recursive: true })
    const error = await run().then(
      () => null,
      (e: unknown) => e
    )
    expect(error).toBeInstanceOf(EdgeFunctionError)
    expect((error as EdgeFunctionError).status).toBe(404)
    expect(existsSync(path.join(dockerPath(), 'volumes'))).toBe(false)
  })
})

describe('the restart hook runs inside the lifecycle slot', () => {
  const replacing: Array<[string, (hook: () => Promise<unknown>) => Promise<unknown>]> = [
    ['function archive', (h) => deployFunctionArchive(SLUG, 'fn', fnTgz(), { onReplaced: h })],
    ['_shared replace', (h) => deploySharedArchive(SLUG, sharedTgz(), { replace: true, onReplaced: h })],
    ['single-file JSON', (h) => deployFunction(SLUG, 'fn', 'Deno.serve(() => new Response("y"))\n', { onReplaced: h })],
    ['delete', (h) => deleteFunction(SLUG, 'fn', { onDeleted: h })],
  ]

  it.each(replacing)('%s: a queued exclusive change runs after the hook, never before it', async (label, run) => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    await deployFunctionArchive(SLUG, 'fn', fnTgz())
    await deploySharedArchive(SLUG, sharedTgz())
    const order: string[] = []
    const pausing: Array<Promise<unknown>> = []
    const hook = async () => {
      // A pause arrives while the hook is probing; it must queue behind this call.
      pausing.push(runExclusiveChange(dockerPath(), async () => void order.push('pause')))
      await new Promise((r) => setTimeout(r, 30))
      order.push('restart')
    }
    await run(hook)
    await Promise.all(pausing)
    expect(order, label).toEqual(['restart', 'pause'])
  })

  it('the hook is not called for a first deploy (nothing to drop)', async () => {
    mkdirSync(path.join(dockerPath(), 'volumes'), { recursive: true })
    let called = 0
    await deployFunctionArchive(SLUG, 'fresh', fnTgz(), { onReplaced: async () => void called++ })
    await deploySharedArchive(SLUG, sharedTgz(), { onReplaced: async () => void called++ })
    expect(called).toBe(0)
  })

  it('a delete of a function in a project that is gone is a 404 and creates nothing', async () => {
    const error = await deleteFunction(SLUG, 'fn').then(
      () => null,
      (e: unknown) => e
    )
    expect((error as EdgeFunctionError).status).toBe(404)
    expect(existsSync(projectPath())).toBe(false)
  })
})
