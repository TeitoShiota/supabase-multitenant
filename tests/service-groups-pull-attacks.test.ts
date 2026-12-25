import { promisify } from 'node:util'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases for the pull-before-up change, built from what real `docker compose`
 * (v2.40, non-tty, as the panel runs it) does rather than from the shape the tests assume.
 *
 * - Compose traps SIGTERM: when `exec`'s timeout fires and the shell execs compose (busybox does),
 *   the error is `killed: true, signal: null, code: 255`, not `signal: 'SIGTERM'`.
 * - Without a tty compose prints one status line per service (`db Pulling`, `db Pulled`,
 *   `rest Skipped - Image is already present locally`, `db  Interrupted`), not layer progress.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  behave: {} as Record<string, () => { stdout?: string; stderr?: string } | never>,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))

vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (
    cmd: string,
    opts: { timeout: number }
  ) => {
    const args = cmd.replace(/^docker compose /, '')
    mocks.calls.push({ args, timeout: opts.timeout })
    const key = Object.keys(mocks.behave).find((k) => args.startsWith(k))
    const out = key ? mocks.behave[key]() : {}
    return { stdout: out.stdout ?? '', stderr: out.stderr ?? '' }
  }
  return { exec }
})

import { applyServiceGroups, sanitizeComposeOutput } from '@/lib/service-groups'

/** What `exec` throws when its timeout kills a compose that handled SIGTERM and exited 255. */
function composeTimeoutExit255(cmd: string, log: string): Error {
  return Object.assign(new Error(`Command failed: docker compose ${cmd}\n${log}`), {
    killed: true,
    signal: null,
    code: 255,
    stdout: '',
    stderr: log,
  })
}

beforeEach(() => {
  mocks.calls.length = 0
  for (const k of Object.keys(mocks.behave)) delete mocks.behave[k]
  mocks.behave['config'] = () => ({ stdout: 'db\nauth\nrest\nstorage\nimgproxy\n' })
  delete process.env.SMT_PULL_TIMEOUT_MS
})

describe('attack: compose exits 255 when the timeout fires (busybox sh in the panel image)', () => {
  it('reports a pull timeout as a download timeout, not as a failure', async () => {
    mocks.behave['pull'] = () => {
      throw composeTimeoutExit255('pull --policy missing db auth rest', ' db Pulling \n db Interrupted \n')
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)
    expect(err.timedOut).toBe(true)
    // The pull process itself was killed (its cap), so nothing continues in the background.
    expect(err.message).toBe(
      'stopped downloading images for db, auth, rest after 60 min without finishing; ' +
        'try again, the download restarts and keeps the layers it already has'
    )
  })

  it('reports an up -d timeout as a start timeout, not as a failure', async () => {
    mocks.behave['up'] = () => {
      throw composeTimeoutExit255('up -d db auth rest', ' Container demo-db Starting \n')
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'], timeoutMs: 120000 }).catch(
      (e) => e
    )
    expect(err.timedOut).toBe(true)
    expect(err.message).toBe('timed out while starting db, auth, rest after 120s; try again')
  })

  it('still treats a plain exit 255 that nobody killed as a failure', async () => {
    mocks.behave['pull'] = () => {
      throw Object.assign(new Error('Command failed: docker compose pull\nauth Error denied'), {
        killed: false,
        signal: null,
        code: 255,
      })
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)
    expect(err.timedOut).toBe(false)
    expect(err.message).toMatch(/auth Error denied/)
  })
})

describe('attack: real non-tty compose status lines', () => {
  it('drops per-service status lines and keeps the error lines (compose v2.40 pull, one image denied)', () => {
    const real = [
      'Command failed: docker compose pull --policy missing db auth rest',
      'rest Skipped - Image is already present locally',
      'auth Error error from registry: denied',
      'denied',
      'db  Interrupted',
      'Error response from daemon: error from registry: denied',
      'denied',
    ].join('\n')
    const out = sanitizeComposeOutput(real)
    expect(out).not.toMatch(/Skipped - Image is already present locally/)
    expect(out).not.toMatch(/^db\s+Interrupted$/m)
    expect(out).toMatch(/auth Error error from registry: denied/)
    expect(out).toMatch(/Error response from daemon: error from registry: denied/)
  })

  it('drops "<service> Pulled" and "Image <ref> Pulling" lines', () => {
    const out = sanitizeComposeOutput(
      [' db Pulling ', ' db Pulled ', ' Image python:3.13-bookworm Pulling ', 'Error: boom'].join('\n')
    )
    expect(out).toBe('Error: boom')
  })
})
