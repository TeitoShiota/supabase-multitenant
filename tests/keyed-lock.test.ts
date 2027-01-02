import { describe, expect, it } from 'vitest'

import { holdProjectEnvLock, lockedKeyCount, withKeyedLock, withProjectEnvLock } from '../src/lib/keyed-lock'

describe('withKeyedLock', () => {
  it('runs tasks for one key one after the other, in call order', async () => {
    const log: string[] = []
    const run = (name: string, ms: number) =>
      withKeyedLock('k', async () => {
        log.push(`start ${name}`)
        await new Promise((r) => setTimeout(r, ms))
        log.push(`end ${name}`)
        return name
      })
    const out = await Promise.all([run('a', 20), run('b', 1), run('c', 1)])
    expect(out).toEqual(['a', 'b', 'c'])
    expect(log).toEqual(['start a', 'end a', 'start b', 'end b', 'start c', 'end c'])
  })

  it('lets different keys run at the same time', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => {
      release = r
    })
    const slow = withKeyedLock('x', () => gate)
    expect(await withKeyedLock('y', async () => 1)).toBe(1)
    release()
    await slow
  })

  it('a task that rejects fails its own caller and does not block the next task', async () => {
    const failing = withKeyedLock('k', async () => {
      throw new Error('boom')
    })
    const next = withKeyedLock('k', async () => 'ok')
    await expect(failing).rejects.toThrow('boom')
    await expect(next).resolves.toBe('ok')
  })

  it('a task that throws synchronously is handled the same way', async () => {
    const failing = withKeyedLock('k', () => {
      throw new Error('sync boom')
    })
    await expect(failing).rejects.toThrow('sync boom')
    await expect(withKeyedLock('k', async () => 'ok')).resolves.toBe('ok')
  })

  it('forgets a key once its queue is empty', async () => {
    await withKeyedLock('gone', async () => undefined)
    await new Promise((r) => setTimeout(r, 0))
    expect(lockedKeyCount()).toBe(0)
  })

  it('a key named like an Object.prototype member is just a key', async () => {
    const out = await Promise.all(['constructor', 'toString', '__proto__', 'hasOwnProperty'].map((k) => withKeyedLock(k, async () => k)))
    expect(out).toEqual(['constructor', 'toString', '__proto__', 'hasOwnProperty'])
  })
})

describe('holdProjectEnvLock', () => {
  it('returns only once the owner is held: it waits for a write already running on the project', async () => {
    const order: string[] = []
    let finish!: () => void
    const running = withProjectEnvLock('busy', async () => {
      order.push('token write starts')
      await new Promise<void>((r) => {
        finish = r
      })
      order.push('token write ends')
    })
    await new Promise((r) => setTimeout(r, 0))
    const held = holdProjectEnvLock('busy').then((release) => {
      order.push('provider save holds the owner')
      return release
    })
    // The token write is still running: the provider save must not be let in yet.
    await new Promise((r) => setTimeout(r, 20))
    expect(order).toEqual(['token write starts'])
    finish()
    const release = await held
    await running
    expect(order).toEqual(['token write starts', 'token write ends', 'provider save holds the owner'])
    // While held, the next writer waits; once released, it runs.
    let next = false
    const after = withProjectEnvLock('busy', async () => {
      next = true
    })
    await new Promise((r) => setTimeout(r, 20))
    expect(next).toBe(false)
    release()
    await after
    expect(next).toBe(true)
  })
})
