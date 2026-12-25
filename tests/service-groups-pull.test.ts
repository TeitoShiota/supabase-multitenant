import { promisify } from 'node:util'
import { beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Enabling a service must not fail because its image is still downloading: `applyServiceGroups`
 * pulls first (long timeout) and only then runs `up -d` (short timeout). These tests drive it with a
 * scripted `docker compose` and look at what was run, with which timeout, and what the user sees.
 */

interface Call {
  args: string
  timeout: number
}

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  // args prefix (e.g. "pull") -> behaviour
  behave: {} as Record<string, () => { stdout?: string; stderr?: string } | never>,
}))

vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))

vi.mock('node:child_process', async () => {
  const exec = ((cmd: string, opts: { timeout: number }, cb: (...a: unknown[]) => void) => {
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

import { ServiceGroupError, applyServiceGroups, pullTimeoutMs, sanitizeComposeOutput } from '@/lib/service-groups'

const PROGRESS = [
  ' ⠿ storage Pulling',
  'a1b2c3d4e5f6 Pulling fs layer',
  'a1b2c3d4e5f6 Downloading [=====>      ]  120.4MB/1.2GB',
  'a1b2c3d4e5f6 Extracting [=======>    ]  500MB/1.2GB',
  'a1b2c3d4e5f6 Verifying Checksum',
  'a1b2c3d4e5f6 Download complete',
  'a1b2c3d4e5f6 Pull complete',
  'a1b2c3d4e5f6 Already exists',
  'a1b2c3d4e5f6 Waiting',
  ' ✔ Image supabase/storage-api:v1 Pulled',
  ' ✔ Container demo-db Healthy',
  'time="2026-12-24T10:00:00+01:00" level=warning msg="The \\"S3_PROTOCOL_ACCESS_KEY_ID\\" variable is not set. Defaulting to a blank string."',
]

/** Shaped like the error `child_process.exec` throws when its `timeout` expires. */
function timeoutError(log: string): Error {
  return Object.assign(new Error(`Command failed: docker compose pull\n${log}`), {
    killed: true,
    signal: 'SIGTERM',
    code: null,
    stdout: log,
    stderr: log,
  })
}

function failure(log: string, code = 1): Error {
  return Object.assign(new Error(`Command failed: docker compose x\n${log}`), {
    killed: false,
    signal: null,
    code,
    stdout: '',
    stderr: log,
  })
}

const ALL_SERVICES = 'db\nauth\nrest\nrealtime\nstorage\nimgproxy\nfunctions\nstudio\nmeta\n'

function words(call: Call): string[] {
  return call.args.split(' ')
}

beforeEach(() => {
  mocks.calls.length = 0
  for (const k of Object.keys(mocks.behave)) delete mocks.behave[k]
  mocks.behave['config'] = () => ({ stdout: ALL_SERVICES })
  delete process.env.SMT_PULL_TIMEOUT_MS
})

describe('applyServiceGroups: pull before up', () => {
  it('pulls the wanted services, then starts them, then stops the rest, in that order', async () => {
    const result = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core', 'storage'] })

    const verbs = mocks.calls.map((c) => words(c)[0])
    expect(verbs).toEqual(['config', 'pull', 'up', 'stop'])
    expect(result.started).toEqual(['db', 'auth', 'rest', 'storage', 'imgproxy'])

    const pull = mocks.calls.find((c) => words(c)[0] === 'pull')!
    expect(words(pull).slice(-5)).toEqual(['db', 'auth', 'rest', 'storage', 'imgproxy'])
    // Only the wanted services are pulled: pulling a disabled group would defeat on-demand groups.
    expect(pull.args).not.toMatch(/\b(realtime|functions|studio|meta)\b/)
  })

  it('pulls only what is missing, so a Studio page load does not hit the registry', async () => {
    await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] })
    const pull = mocks.calls.find((c) => words(c)[0] === 'pull')!
    expect(pull.args).toContain('--policy missing')
  })

  it('waits 15 min for the pull by default and gives up -d the existing short timeout (2 min)', async () => {
    expect(pullTimeoutMs()).toBe(15 * 60 * 1000)
    await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] })
    const up = mocks.calls.find((c) => words(c)[0] === 'up')!
    expect(up.timeout).toBe(120000)
  })

  it('does not bind the pull process to the wait: it gets a hard cap far above the wait', async () => {
    await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'], timeoutMs: 5000 })
    const byVerb = Object.fromEntries(mocks.calls.map((c) => [words(c)[0], c.timeout]))
    expect(byVerb.up).toBe(5000)
    expect(byVerb.pull).toBeGreaterThan(15 * 60 * 1000)
  })

  it('takes the pull wait from SMT_PULL_TIMEOUT_MS', async () => {
    process.env.SMT_PULL_TIMEOUT_MS = '45000'
    expect(pullTimeoutMs()).toBe(45000)
    await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] })
    expect(mocks.calls.find((c) => words(c)[0] === 'up')!.timeout).toBe(120000)
  })

  it.each(['', '   ', '0', '-5', 'abc', '1e999', 'NaN', '12.5', '0x10', '99999999999999999999'])(
    'ignores a bad SMT_PULL_TIMEOUT_MS (%j) and keeps the 15 minute default',
    (bad) => {
      process.env.SMT_PULL_TIMEOUT_MS = bad
      expect(pullTimeoutMs()).toBe(15 * 60 * 1000)
    }
  )

  it('does not pull or start anything when no wanted service is in the compose file', async () => {
    mocks.behave['config'] = () => ({ stdout: 'meta\nstudio\n' })
    const result = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] })
    expect(mocks.calls.map((c) => words(c)[0])).not.toContain('pull')
    expect(mocks.calls.map((c) => words(c)[0])).not.toContain('up')
    expect(result.started).toEqual([])
  })
})

describe('applyServiceGroups: the pull times out', () => {
  beforeEach(() => {
    mocks.behave['pull'] = () => {
      throw timeoutError(PROGRESS.join('\n'))
    }
  })

  it('says the download was stopped (not that it continues), names the services, and shows no pull log', async () => {
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core', 'storage'] }).catch(
      (e) => e
    )

    expect(err).toBeInstanceOf(ServiceGroupError)
    // Compose itself was killed by its cap here, so nothing continues; the caller's own wait running
    // out (which does say "continues") is covered in service-groups-pull-background.test.ts.
    expect(err.message).toBe(
      'stopped downloading images for db, auth, rest, storage, imgproxy after 60 min without finishing; ' +
        'try again, the download restarts and keeps the layers it already has'
    )
    expect(err.message).not.toMatch(/Downloading|Pulling|Command failed|Extracting|level=warning/)
    expect(JSON.stringify(err.detail)).not.toMatch(/Downloading|Pulling|Extracting|level=warning/)
  })

  it('never reaches up -d, so the services are not started half-pulled', async () => {
    await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch(() => undefined)
    expect(mocks.calls.map((c) => words(c)[0])).not.toContain('up')
    expect(mocks.calls.map((c) => words(c)[0])).not.toContain('stop')
  })
})

describe('applyServiceGroups: up -d times out', () => {
  it('reports a timeout while starting, not the raw log, and names the services', async () => {
    mocks.behave['up'] = () => {
      throw timeoutError(PROGRESS.join('\n'))
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)

    expect(err).toBeInstanceOf(ServiceGroupError)
    expect(err.message).toBe('timed out while starting db, auth, rest after 120s; try again')
    expect(err.message).not.toMatch(/Downloading|Pulling|Command failed|level=warning/)
  })

  it('uses the caller-supplied timeout in that message', async () => {
    mocks.behave['up'] = () => {
      throw timeoutError('')
    }
    const err = await applyServiceGroups({
      projectDir: '/p/demo',
      groups: ['core'],
      timeoutMs: 30000,
    }).catch((e) => e)
    expect(err.message).toBe('timed out while starting db, auth, rest after 30s; try again')
  })
})

describe('applyServiceGroups: other failures are cleaned, not hidden', () => {
  it('keeps the real error line of a failed pull and drops the progress lines', async () => {
    mocks.behave['pull'] = () => {
      throw failure(
        [
          ...PROGRESS,
          'Error response from daemon: pull access denied for supabase/storage-api, repository does not exist',
        ].join('\n')
      )
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core', 'storage'] }).catch(
      (e) => e
    )
    expect(err).toBeInstanceOf(ServiceGroupError)
    expect(err.message).toContain('pull access denied for supabase/storage-api')
    expect(err.message).toContain('docker compose pull failed in demo')
    for (const line of PROGRESS) expect(err.message).not.toContain(line)
    expect(err.message).not.toMatch(/Downloading|Pulling fs layer|Pull complete|level=warning/)
  })

  it('also cleans the error of a failed up -d', async () => {
    mocks.behave['up'] = () => {
      throw failure([...PROGRESS, 'Container demo-db is unhealthy'].join('\n'))
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)
    expect(err.message).toContain('Container demo-db is unhealthy')
    expect(err.message).not.toMatch(/Downloading|Pulling fs layer|Pull complete|level=warning/)
  })

  it('treats a process killed for its output size as a failure, not a download timeout', async () => {
    mocks.behave['pull'] = () => {
      throw Object.assign(new Error('stdout maxBuffer length exceeded'), {
        killed: true,
        signal: 'SIGTERM',
        code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER',
      })
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)
    expect(err.message).not.toMatch(/continues in the background/)
    expect(err.message).toContain('maxBuffer')
  })

  it('does not treat a non-timeout kill signal as a download timeout', async () => {
    mocks.behave['pull'] = () => {
      throw Object.assign(new Error('Command failed: killed'), {
        killed: false,
        signal: 'SIGKILL',
        code: null,
      })
    }
    const err = await applyServiceGroups({ projectDir: '/p/demo', groups: ['core'] }).catch((e) => e)
    expect(err.message).not.toMatch(/continues in the background/)
  })
})

describe('sanitizeComposeOutput', () => {
  it('drops progress lines and keeps everything else, in order', () => {
    const text = [...PROGRESS, 'real problem one', ' ⠿ rest Pulling', 'real problem two'].join('\n')
    expect(sanitizeComposeOutput(text)).toBe('real problem one\nreal problem two')
  })

  it('handles carriage-return progress redraws', () => {
    const text = 'abc Downloading [=>   ] 1MB/9MB\rabc Downloading [===>  ] 5MB/9MB\rerror: boom'
    expect(sanitizeComposeOutput(text)).toBe('error: boom')
  })

  it('does not drop a real error that merely mentions a progress word', () => {
    const msg = 'Error response from daemon: failed to resolve reference: Pulling is not allowed'
    expect(sanitizeComposeOutput(msg)).toBe(msg)
  })

  it('caps a huge message instead of returning megabytes to the browser', () => {
    const out = sanitizeComposeOutput('x'.repeat(5_000_000) + '\nthe end')
    expect(out.length).toBeLessThanOrEqual(2100)
    expect(out.endsWith('the end')).toBe(true)
  })

  it('survives empty, whitespace and unicode input', () => {
    expect(sanitizeComposeOutput('')).toBe('')
    expect(sanitizeComposeOutput('   \n \r\n')).toBe('')
    expect(sanitizeComposeOutput('fejl: kunne ikke hente æøå 🚀')).toBe('fejl: kunne ikke hente æøå 🚀')
  })
})
