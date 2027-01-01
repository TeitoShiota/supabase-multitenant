import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { mergeEnvFile } from '../src/lib/env-file'
import { withKeyedLock } from '../src/lib/keyed-lock'

/**
 * Reviewer attacks on the write queue (ADR-0006): a caller that arrives while a later task is still
 * queued, and one file reached through two spellings of its directory.
 */
let data: string

beforeEach(() => {
  const base = path.join(os.homedir(), '.cache', 'smt-tmp')
  fs.mkdirSync(base, { recursive: true })
  data = fs.mkdtempSync(path.join(base, 'env-queue-review-'))
  process.env.SUPABASE_MULTITENANT_MODE = 'production'
  process.env.DATA_PATH = data
})
afterEach(() => fs.rmSync(data, { recursive: true, force: true }))

describe('write queue: reviewer attacks', () => {
  it('a caller that arrives after the first task ended still waits for the task running behind it', async () => {
    const log: string[] = []
    let releaseB!: () => void
    const gateB = new Promise<void>((r) => {
      releaseB = r
    })
    const a = withKeyedLock('review-k', async () => {
      log.push('a')
    })
    const b = withKeyedLock('review-k', async () => {
      log.push('b start')
      await gateB
      log.push('b end')
    })
    await a
    // Let the bookkeeping of `a` run: it must not forget that `b` is still queued.
    await new Promise((r) => setTimeout(r, 10))
    const c = withKeyedLock('review-k', async () => {
      log.push('c')
    })
    await new Promise((r) => setTimeout(r, 10))
    releaseB()
    await Promise.all([b, c])
    expect(log).toEqual(['a', 'b start', 'b end', 'c'])
  })

  it('the same .env reached through a linked directory queues behind the same writers', async () => {
    const docker = path.join(data, 'projects', 'one', 'docker')
    fs.mkdirSync(docker, { recursive: true })
    fs.writeFileSync(path.join(docker, '.env'), 'JWT_SECRET=j\n', { mode: 0o600 })
    const alias = path.join(data, 'alias-projects')
    fs.symlinkSync(path.join(data, 'projects'), alias)
    const real = path.join(docker, '.env')
    const viaLink = path.join(alias, 'one', 'docker', '.env')
    await Promise.all(
      Array.from({ length: 16 }, (_, i) => mergeEnvFile(i % 2 ? viaLink : real, { [`LINKED_${i}`]: 'v' }))
    )
    const keys = fs
      .readFileSync(real, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map((l) => l.slice(0, l.indexOf('=')))
    expect(keys.filter((k) => k.startsWith('LINKED_'))).toHaveLength(16)
    expect(keys).toContain('JWT_SECRET')
  })
})
