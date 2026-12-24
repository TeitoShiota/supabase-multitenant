import { afterEach, describe, expect, it, vi } from 'vitest'

const verify = vi.fn()
const assertPath = vi.fn()

vi.mock('../src/lib/data-path-guard', async (orig) => ({
  ...(await orig<typeof import('../src/lib/data-path-guard')>()),
  verifyDataPathAtStartup: (...a: unknown[]) => verify(...a),
  assertDataPath: (...a: unknown[]) => assertPath(...a),
}))

const started: string[] = []
vi.mock('../src/lib/idle-reaper-runtime', () => ({ startOnce: () => started.push('reaper') }))
vi.mock('../src/lib/backup-scheduler-runtime', () => ({ startBackupSchedulerOnce: () => started.push('backups') }))
vi.mock('../src/lib/traefik', () => ({
  ensurePanelFileRoute: async () => {
    started.push('route')
    return null
  },
}))

afterEach(() => {
  vi.unstubAllEnvs()
  verify.mockReset()
  assertPath.mockReset()
  started.length = 0
})

describe('startup hook', () => {
  it('refuses to start the server when the data path is wrong, before anything else runs', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'nodejs')
    verify.mockRejectedValue(new Error('DATA_PATH /srv/smt is not visible'))
    const { register } = await import('../src/instrumentation')
    await expect(register()).rejects.toThrow(/DATA_PATH \/srv\/smt/)
    expect(started).toEqual([])
  })

  it('starts the housekeeping when the data path is fine', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'nodejs')
    verify.mockResolvedValue(undefined)
    const { register } = await import('../src/instrumentation')
    await register()
    expect(started).toEqual(['reaper', 'backups', 'route'])
  })

  it('does not check on the edge runtime (no docker socket there)', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'edge')
    const { register } = await import('../src/instrumentation')
    await register()
    expect(verify).not.toHaveBeenCalled()
  })
})

describe('every compose call goes through the guard', () => {
  it('composeEnv refuses when the guard throws, and never returns an environment', async () => {
    assertPath.mockRejectedValue(new Error('DATA_PATH mismatch'))
    const { composeEnv } = await import('../src/lib/compose-env')
    await expect(composeEnv('/tmp/none')).rejects.toThrow(/DATA_PATH mismatch/)
  })

  it('composeEnv still returns the environment when the guard passes', async () => {
    assertPath.mockResolvedValue({ status: 'ok' })
    const { composeEnv } = await import('../src/lib/compose-env')
    await expect(composeEnv('/tmp/none')).resolves.toBeTypeOf('object')
  })
})

describe('all compose call sites use composeEnv (so none can bypass the guard)', () => {
  it('every `docker compose` exec in src passes env from composeEnv', async () => {
    const { readFileSync, readdirSync, statSync } = await import('node:fs')
    const { join } = await import('node:path')
    const walk = (d: string): string[] =>
      readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith('.ts') ? [join(d, f)] : []))
    const offenders: string[] = []
    let sites = 0
    for (const file of walk('src')) {
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((line, i) => {
        if (!/execAsync\(\s*`?'?"?docker compose (pull|up|ps|stop|start|down|\$\{)/.test(line)) return
        sites++
        if (!lines.slice(i, i + 8).join('\n').includes('composeEnv(')) offenders.push(`${file}:${i + 1}`)
      })
    }
    expect(sites).toBeGreaterThan(5)
    expect(offenders).toEqual([])
  })
})
