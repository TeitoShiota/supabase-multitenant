import { promisify } from 'node:util'
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Pause and delete take part in the per-project change order (runExclusiveChange), and a Studio
 * call that only re-applies stored state never stops what another change started.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as string[],
  pending: [] as Array<() => void>,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))
// The optional external database endpoint talks to real docker; these tests are about the project lock.
vi.mock('@/lib/external-db-apply', () => ({
  registerTenantOnPooler: async () => ({ status: 'disabled' }),
  unregisterTenantFromPooler: async () => ({ status: 'disabled' }),
}))
vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push(args)
    if (args.startsWith('config')) return { stdout: 'db\nauth\nstorage\nstudio\n', stderr: '' }
    if (args.startsWith('pull') && args.split(' ').includes('storage')) {
      await new Promise<void>((resolve) => mocks.pending.push(resolve))
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import {
  applyServiceGroups,
  generationStateSize,
  runExclusiveChange,
} from '@/lib/service-groups'

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.pending.length = 0
})

afterEach(async () => {
  for (const r of mocks.pending.splice(0)) r()
  await vi.runAllTimersAsync()
  vi.useRealTimers()
})

describe('runExclusiveChange', () => {
  it('cancels an enable that is still downloading (delete/pause win)', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/ex-a', groups: ['core', 'storage'] })
    const outcome = enable.then(
      () => 'resolved',
      (e: unknown) => (e as Error).message
    )
    await vi.advanceTimersByTimeAsync(5)
    await runExclusiveChange('/p/ex-a', async () => {
      mocks.calls.push('down')
    })
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    expect(await outcome).toMatch(/replaced by a newer change/)
    expect(mocks.calls.some((c) => c.startsWith('up'))).toBe(false)
  })

  it('does not overlap an up -d that is already running', async () => {
    let inUp = 0
    let overlap = false
    const first = runExclusiveChange('/p/ex-b', async () => {
      inUp++
      await new Promise((r) => setTimeout(r, 50))
      inUp--
    })
    const second = runExclusiveChange('/p/ex-b', async () => {
      if (inUp > 0) overlap = true
    })
    await vi.advanceTimersByTimeAsync(100)
    await Promise.all([first, second])
    expect(overlap).toBe(false)
  })

  it('a failing exclusive command does not wedge the queue or leak state', async () => {
    await expect(
      runExclusiveChange('/p/ex-c', async () => {
        throw new Error('docker down')
      })
    ).rejects.toThrow('docker down')
    await expect(runExclusiveChange('/p/ex-c', async () => 'ok')).resolves.toBe('ok')
    expect(generationStateSize()).toBe(0)
  })

  it('does not touch another project', async () => {
    const enable = applyServiceGroups({ projectDir: '/p/ex-d', groups: ['core', 'storage'] })
    await vi.advanceTimersByTimeAsync(5)
    await runExclusiveChange('/p/ex-other', async () => undefined)
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await expect(enable).resolves.toBeDefined()
  })
})

describe('Studio call that re-applies stored state', () => {
  it('does not stop services started by the enable it joined', async () => {
    // Enable storage (waiting in the download), then a Studio load with the OLD stored set + dashboard.
    const enable = applyServiceGroups({ projectDir: '/p/ex-e', groups: ['core', 'storage'] })
    enable.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    const studio = applyServiceGroups({
      projectDir: '/p/ex-e',
      groups: ['core', 'dashboard'],
      pullWaitMs: 45000,
    })
    studio.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5)
    for (const r of mocks.pending.splice(0)) r()
    await vi.advanceTimersByTimeAsync(5)
    await Promise.allSettled([enable, studio])
    const stops = mocks.calls.filter((c) => c.startsWith('stop'))
    expect(stops.some((c) => c.split(' ').includes('storage'))).toBe(false)
  })

  it('pauseProject and deleteProject both go through runExclusiveChange', () => {
    const src = readFileSync('src/lib/project.ts', 'utf8')
    expect(src).toMatch(/runExclusiveChange\(projectDir, async \(\) =>\s+execAsync\('docker compose stop'/)
    // delete wraps the whole teardown (compose down, folder, row) and holds the project
    expect(src).toMatch(/runExclusiveChange\(\s*dockerDir,[\s\S]*docker compose down[\s\S]*\{ hold: true \}/)
  })
})
