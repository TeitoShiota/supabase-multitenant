import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * `up -d` / `stop` on one project run one after the other (callers that joined one image download
 * are released together and would otherwise race on container names). Different projects stay
 * parallel, and a failing call never wedges the queue.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; cwd: string; timeout: number }>,
  gates: [] as Array<{ cwd: string; args: string; release: (err?: Error) => void }>,
  inFlight: new Map<string, number>(),
  maxInFlight: new Map<string, number>(),
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))

vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (
    cmd: string,
    opts: { cwd: string; timeout: number }
  ) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push({ args, cwd: opts.cwd, timeout: opts.timeout })
    if (args.startsWith('config')) return { stdout: 'db\nauth\nrest\nrealtime\n', stderr: '' }
    if (args.startsWith('up') || args.startsWith('stop')) {
      const n = (mocks.inFlight.get(opts.cwd) ?? 0) + 1
      mocks.inFlight.set(opts.cwd, n)
      mocks.maxInFlight.set(opts.cwd, Math.max(mocks.maxInFlight.get(opts.cwd) ?? 0, n))
      try {
        await new Promise<void>((resolve, reject) =>
          mocks.gates.push({ cwd: opts.cwd, args, release: (err) => (err ? reject(err) : resolve()) })
        )
      } finally {
        mocks.inFlight.set(opts.cwd, (mocks.inFlight.get(opts.cwd) ?? 1) - 1)
      }
    }
    return { stdout: '', stderr: '' }
  }
  return { exec }
})

import { applyServiceGroups, recreateServices, stopServices } from '@/lib/service-groups'

const tick = () => vi.advanceTimersByTimeAsync(5)

/** Release gates one at a time until nothing is waiting. */
async function drain(err?: Error) {
  for (let i = 0; i < 40; i++) {
    await tick()
    const g = mocks.gates.shift()
    if (!g) return
    g.release(err)
  }
}

beforeEach(() => {
  vi.useFakeTimers()
  mocks.calls.length = 0
  mocks.gates.length = 0
  mocks.inFlight.clear()
  mocks.maxInFlight.clear()
})

afterEach(async () => {
  await drain()
  vi.useRealTimers()
})

describe('per-project serialisation of up -d / stop', () => {
  it('runs two applyServiceGroups on one project one at a time', async () => {
    const a = applyServiceGroups({ projectDir: '/p/one', groups: ['core'] })
    const b = applyServiceGroups({ projectDir: '/p/one', groups: ['core'] })
    await drain()
    await Promise.all([a, b])
    expect(mocks.maxInFlight.get('/p/one')).toBe(1)
    expect(mocks.calls.filter((c) => c.args.startsWith('up'))).toHaveLength(2)
  })

  it('does not hold up another project', async () => {
    const a = applyServiceGroups({ projectDir: '/p/one', groups: ['core'] })
    const b = applyServiceGroups({ projectDir: '/p/two', groups: ['core'] })
    await tick()
    await tick()
    // Both `up` are in flight at the same time although neither has finished.
    expect(mocks.gates.map((g) => g.cwd).sort()).toEqual(['/p/one', '/p/two'])
    await drain()
    await Promise.all([a, b])
  })

  it('a failing up -d does not wedge the queue: the next call still runs', async () => {
    const a = applyServiceGroups({ projectDir: '/p/fail', groups: ['core'] }).catch((e) => e)
    const b = applyServiceGroups({ projectDir: '/p/fail', groups: ['core'] }).catch((e) => e)
    await tick()
    await tick()
    mocks.gates.shift()!.release(Object.assign(new Error('Command failed: boom'), { code: 1 }))
    await tick()
    await tick()
    // The second caller's `up` starts after the first one failed.
    expect(mocks.gates).toHaveLength(1)
    expect(mocks.gates[0].args).toMatch(/^up/)
    await drain()
    expect(await a).toBeInstanceOf(Error)
    expect(await b).toMatchObject({ started: ['db', 'auth', 'rest'] })
    expect(mocks.maxInFlight.get('/p/fail')).toBe(1)
  })

  it('stop and recreate on one project do not overlap an up -d', async () => {
    const a = applyServiceGroups({ projectDir: '/p/mix', groups: ['core'] })
    const b = stopServices('/p/mix', ['realtime'])
    const c = recreateServices('/p/mix', ['auth'])
    await drain()
    await Promise.all([a, b, c])
    expect(mocks.maxInFlight.get('/p/mix')).toBe(1)
  })

  it('leaves no state behind: a later call on the same project starts at once', async () => {
    const a = applyServiceGroups({ projectDir: '/p/clean', groups: ['core'] })
    await drain()
    await a
    const b = applyServiceGroups({ projectDir: '/p/clean', groups: ['core'] })
    await tick()
    await tick()
    expect(mocks.gates).toHaveLength(1)
    await drain()
    await b
  })
})
