import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { promisify } from 'node:util'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Every writer of a project's `.env` and `project_env_vars` runs under one per-project owner
 * (ADR-0006), so a pipeline token that writes a key while another writer writes the same key cannot
 * leave the file and the database holding different values.
 *
 * For each writer the race is forced where the two halves of its write meet: one of its database
 * writes is held until a token write has had its chance to run. Without a shared owner the token
 * write finishes in that window and the writer then overwrites one half of it. The database is in
 * memory; the files, the locks and every writer are real. Docker is faked at the process boundary.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectUpdate: vi.fn(),
  effective: vi.fn(),
  calls: [] as string[],
  dir: '',
  created: new Set<string>(),
  running: new Set<string>(),
  db: new Map<string, string>(),
  /** Hold one database write until `gate` opens. `seen` fires when the write has arrived. */
  hold: null as null | {
    key: string
    value: string
    when: 'before' | 'after'
    seen: () => void
    gate: Promise<void>
  },
  failRecord: null as null | ((key: string) => boolean),
}))

vi.mock('@/lib/db', () => {
  const upsert = async ({
    where,
    update,
  }: {
    where: { projectId_key: { key: string } }
    update: { value: string }
  }) => {
    const key = where.projectId_key.key
    if (mocks.failRecord?.(key)) throw new Error('db down')
    const h = mocks.hold && mocks.hold.key === key && mocks.hold.value === update.value ? mocks.hold : null
    if (h && h.when === 'before') {
      h.seen()
      await h.gate
    }
    mocks.db.set(key, update.value)
    if (h && h.when === 'after') {
      h.seen()
      await h.gate
    }
    return {}
  }
  return {
    prisma: {
      project: { findUnique: mocks.projectFind, update: mocks.projectUpdate },
      projectEnvVar: {
        upsert,
        findMany: async () => [...mocks.db].map(([key, value]) => ({ key, value })),
        deleteMany: async ({ where }: { where: { key: string | { in: string[] } } }) => {
          const keys = typeof where.key === 'string' ? [where.key] : where.key.in
          for (const k of keys) mocks.db.delete(k)
          return {}
        },
        updateMany: async ({ where, data }: { where: { key: string }; data: { value: string } }) => {
          mocks.db.set(where.key, data.value)
          return {}
        },
      },
      panelSettings: { findMany: async () => [], deleteMany: async () => ({}), upsert: async () => ({}) },
      $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
    },
  }
})
vi.mock('@/lib/paths', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/paths')>()),
  getProjectsBasePath: () => mocks.dir,
}))
vi.mock('@/lib/compose-env', () => ({ composeEnv: async () => ({}) }))
vi.mock('@/lib/compose-config', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/compose-config')>()),
  effectiveServiceEnv: mocks.effective,
}))

const fakeDocker = vi.hoisted(() => () => {
  const SERVICES = ['db', 'auth', 'rest', 'studio']

  async function run(cmd: string): Promise<{ stdout: string; stderr: string }> {
    const args = cmd.replace(/^docker compose /, '').replace(/['"]/g, '')
    mocks.calls.push(args)
    const [verb, ...rest] = args.split(/\s+/)
    const named = rest.filter((w) => !w.startsWith('-'))
    if (verb === 'config') return { stdout: SERVICES.join('\n') + '\n', stderr: '' }
    if (verb === 'ps') {
      const rows = [...mocks.created].map((s) => ({
        Service: s,
        Name: `acme-${s}`,
        State: mocks.running.has(s) ? 'running' : 'exited',
      }))
      if (rest.includes('--services')) return { stdout: rows.map((r) => r.Service).join('\n'), stderr: '' }
      if (rest.includes('-q') || rest.includes('--quiet')) {
        return { stdout: rows.map((r) => `id-${r.Service}`).join('\n'), stderr: '' }
      }
      return { stdout: rows.map((r) => JSON.stringify({ ...r, Status: 'Up 2 minutes', Health: '' })).join('\n'), stderr: '' }
    }
    if (verb === 'up' || verb === 'restart') {
      for (const s of named.length > 0 ? named : SERVICES) {
        mocks.created.add(s)
        mocks.running.add(s)
      }
    }
    return { stdout: '', stderr: '' }
  }

  const exec = ((_c: string, _o: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified exec only'))
  }) as unknown as typeof import('node:child_process').exec
  ;(exec as unknown as Record<symbol, unknown>)[promisify.custom] = (cmd: string) => run(cmd)

  const execFile = ((_f: string, _a: unknown, _o: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error('promisified execFile only'))
  }) as unknown as typeof import('node:child_process').execFile
  ;(execFile as unknown as Record<symbol, unknown>)[promisify.custom] = (file: string, argv: string[] = []) =>
    run([file, ...argv].join(' '))

  return { exec, execFile }
})

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  ...fakeDocker(),
}))
vi.mock('child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('child_process')>()),
  ...fakeDocker(),
}))

import { clearAiSettings } from '@/lib/ai-settings'
import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'
import { updateProjectEnvVars } from '@/lib/project'

const E = 'GOTRUE_MFA_TOTP_ENROLL_ENABLED'
const V = 'GOTRUE_MFA_TOTP_VERIFY_ENABLED'
const M = 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'
const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const ENV = 'POSTGRES_PASSWORD=keepme\nJWT_SECRET=old\n'
const API = [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }]

const docker = () => path.join(mocks.dir, 'acme', 'docker')
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const envFile = () => fsp.readFile(path.join(docker(), '.env'), 'utf8')
const fileValue = async (key: string) =>
  (await envFile())
    .split('\n')
    .find((l) => l.startsWith(`${key}=`))
    ?.slice(key.length + 1)

type Outcome = { ok: boolean; status?: number; error?: string }
const settle = (p: Promise<unknown>): Promise<Outcome> =>
  p.then(
    (r) => r as Outcome,
    (e) => ({ ok: false, status: 500, error: e instanceof Error ? e.message : String(e) })
  )

/**
 * Hold the writer's write of `key` (to `value`), start `token` once it is held, give the token a
 * window to finish if nothing stops it, then let the writer go. Returns the writer's outcome.
 */
async function race(
  hold: { key: string; value: string; when: 'before' | 'after' },
  writer: () => Promise<unknown>,
  token: () => Promise<unknown>
): Promise<Outcome> {
  let release!: () => void
  const gate = new Promise<void>((r) => {
    release = r
  })
  let seenFn!: () => void
  const seen = new Promise<void>((r) => {
    seenFn = r
  })
  mocks.hold = { ...hold, seen: seenFn, gate }
  const w = settle(writer())
  // The held write must be reached, or the test proves nothing: fail loudly instead of passing.
  const reached = await Promise.race([seen.then(() => true), sleep(1500).then(() => false)])
  if (!reached) {
    release()
    await w
    mocks.hold = null
    throw new Error(`the held write of ${hold.key} was never reached`)
  }
  const t = token()
  await Promise.race([t, sleep(200)])
  release()
  const out = await w
  await t
  mocks.hold = null
  return out
}

let status = 'active'

beforeEach(async () => {
  const base = path.join(os.homedir(), '.cache', 'smt-tmp')
  await fsp.mkdir(base, { recursive: true })
  mocks.dir = await fsp.mkdtemp(path.join(base, 'b6-writers-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), ENV)
  mocks.calls.length = 0
  mocks.hold = null
  mocks.failRecord = null
  mocks.db = new Map([
    ['POSTGRES_PASSWORD', 'keepme'],
    ['JWT_SECRET', 'old'],
  ])
  mocks.created = new Set(['db', 'auth', 'rest', 'studio'])
  mocks.running = new Set(['db', 'auth', 'rest', 'studio'])
  status = 'active'
  mocks.effective.mockReset().mockResolvedValue({ [E]: 'true', [V]: 'true', [M]: '5' })
  mocks.projectFind.mockReset().mockImplementation(async () => ({ id: 'p1', slug: 'acme', status, envVars: API }))
  mocks.projectUpdate.mockReset().mockImplementation(async ({ data }: { data: { status?: string } }) => {
    if (data.status) status = data.status
    return {}
  })
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  vi.spyOn(console, 'log').mockImplementation(() => undefined)
})

afterEach(async () => {
  vi.restoreAllMocks()
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

const tokenWrite = (key: string, value: string) => () =>
  updateProjectEnvVars('p1', { [key]: value }, { removeMissing: false })

describe('every writer of .env and project_env_vars shares the per-project owner (file == database)', () => {
  it('saveProvider (file first, then the record)', async () => {
    const KEY = 'GOTRUE_EXTERNAL_GITHUB_ENABLED'
    const out = await race(
      { key: KEY, value: 'false', when: 'before' },
      () => saveProvider('p1', { provider: 'github', enabled: false }),
      tokenWrite(KEY, 'true')
    )
    expect(out.ok).toBe(true)
    expect(await fileValue(KEY)).toBe(mocks.db.get(KEY))
  })

  it('saveMfa (file first, then the record)', async () => {
    const out = await race(
      { key: M, value: '5', when: 'before' },
      () => saveMfa('p1', { maxEnrolledFactors: 5 }),
      tokenWrite(M, '9')
    )
    expect(out.ok).toBe(true)
    expect(await fileValue(M)).toBe(mocks.db.get(M))
  })

  it('applyToStudio via clearAiSettings (record first, then the file)', async () => {
    const KEY = 'OPENAI_API_KEY'
    await race(
      { key: KEY, value: '', when: 'after' },
      () => clearAiSettings('p1'),
      tokenWrite(KEY, 'sk-from-token')
    )
    expect(await fileValue(KEY)).toBe(mocks.db.get(KEY))
  })

  it('B5: a failed provider save puts .env back without erasing a token write made meanwhile', async () => {
    const KEY = 'GOTRUE_EXTERNAL_GITHUB_ENABLED'
    const realRead = fsp.readFile.bind(fsp)
    let armed = false
    let token: Promise<unknown> = Promise.resolve()
    const spy = vi.spyOn(fsp, 'readFile').mockImplementation((async (file: unknown, opts: unknown) => {
      const text = await realRead(file as string, opts as never)
      if (armed && String(file).endsWith(`${path.sep}.env`)) {
        // The undo has just read .env; a token write starts now and gets time to finish if nothing stops it.
        armed = false
        token = tokenWrite('CI_FLAG', '1')()
        await Promise.race([token, sleep(200)])
      }
      return text
    }) as never)
    mocks.failRecord = (k) => {
      if (k === KEY) {
        armed = true
        return true
      }
      return false
    }
    try {
      const out = await settle(saveProvider('p1', { provider: 'github', enabled: false }))
      expect(out.ok).toBe(false)
      await token
    } finally {
      spy.mockRestore()
    }
    expect(mocks.db.get('CI_FLAG')).toBe('1')
    expect(await fileValue('CI_FLAG')).toBe('1')
    expect(await envFile()).toContain('POSTGRES_PASSWORD=keepme')
  })
})

describe('the remaining writers of .env and project_env_vars (file == database)', () => {
  it('deploy: the security-applied marker (file first, then the record)', async () => {
    const { markSecurityApplied } = await import('@/lib/project')
    const KEY = 'SBMT_SECURITY_PENDING'
    mocks.db.set(KEY, 'true')
    await fsp.appendFile(path.join(docker(), '.env'), `${KEY}=true\n`)
    // updateMany is the marker's record write: hold it by wrapping the in-memory table.
    const { prisma } = await import('@/lib/db')
    const table = prisma.projectEnvVar as unknown as { updateMany: (a: unknown) => Promise<unknown> }
    const orig = table.updateMany
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    let seen!: () => void
    const arrived = new Promise<void>((r) => (seen = r))
    table.updateMany = async (a: unknown) => {
      seen()
      await gate
      return orig(a)
    }
    try {
      const w = markSecurityApplied({ id: 'p1', slug: 'acme' })
      await Promise.race([arrived, sleep(3000)])
      const t = tokenWrite(KEY, 'true')()
      await Promise.race([t, sleep(200)])
      release()
      await w
      await t
    } finally {
      table.updateMany = orig
    }
    expect(await fileValue(KEY)).toBe(mocks.db.get(KEY))
  })

  it('deploy: the SMTP migration decides and writes as one step', async () => {
    const { migrateProjectSmtp } = await import('@/lib/project')
    await fsp.appendFile(path.join(docker(), '.env'), 'SMTP_HOST=supabase-mail\n')
    mocks.db.set('SMTP_HOST', 'supabase-mail')
    const saved = { ...process.env }
    Object.assign(process.env, {
      PLATFORM_SMTP_HOST: 'smtp.example.test',
      PLATFORM_SMTP_PORT: '587',
      PLATFORM_SMTP_USER: 'u',
      PLATFORM_SMTP_PASS: 'throwaway-test-pass',
      PLATFORM_SMTP_FROM: 'noreply@example.test',
    })
    try {
      const out = await race(
        { key: 'SMTP_HOST', value: 'smtp.example.test', when: 'before' },
        () => migrateProjectSmtp({ id: 'p1', slug: 'acme' }).then((changed) => ({ ok: changed })),
        tokenWrite('SMTP_HOST', 'token.example.test')
      )
      expect(out.ok).toBe(true)
    } finally {
      process.env = saved
    }
    for (const key of ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER']) {
      expect(await fileValue(key)).toBe(mocks.db.get(key))
    }
  })

  it('gateway sync / add storage: the backfill repairs the file and mirrors it as one step', async () => {
    const { backfillStorageEnv } = await import('@/lib/storage-env')
    const { mirrorStorageEnv } = await import('@/lib/storage-env-mirror')
    await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), `${COMPOSE}  storage:\n    image: supabase/storage-api:v1\n`)
    const KEY = 'STORAGE_TENANT_ID'
    const out = await race(
      { key: KEY, value: 'acme', when: 'before' },
      () =>
        backfillStorageEnv(['acme'], async (slug, values) => {
          await mirrorStorageEnv(slug, values)
        }).then((r) => ({ ok: r.failed.length === 0 })),
      tokenWrite(KEY, 'set-by-token')
    )
    expect(out.ok).toBe(true)
    expect(await fileValue(KEY)).toBe(mocks.db.get(KEY))
  })

  it('applyToStudio via saveAiSettings (record first, then the file)', async () => {
    const { saveAiSettings } = await import('@/lib/ai-settings')
    const KEY = 'OPENAI_API_KEY'
    const t0 = Date.now()
    await race(
      { key: KEY, value: 'sk-test-throwaway', when: 'after' },
      () => saveAiSettings('p1', { provider: 'openai', apiKey: 'sk-test-throwaway' }),
      tokenWrite(KEY, 'sk-from-token')
    )
    // The hold must have been reached (the race waits 3 s for it otherwise): the test is not vacuous.
    expect(Date.now() - t0).toBeLessThan(2500)
    expect(await fileValue(KEY)).toBe(mocks.db.get(KEY))
  })

  it('B5 also holds for a failed MFA save: a token key written during the undo survives', async () => {
    const realRead = fsp.readFile.bind(fsp)
    let armed = false
    let token: Promise<unknown> = Promise.resolve()
    const spy = vi.spyOn(fsp, 'readFile').mockImplementation((async (file: unknown, opts: unknown) => {
      const text = await realRead(file as string, opts as never)
      if (armed && String(file).endsWith(`${path.sep}.env`)) {
        armed = false
        token = tokenWrite('CI_FLAG', '1')()
        await Promise.race([token, sleep(200)])
      }
      return text
    }) as never)
    mocks.failRecord = (k) => {
      if (k === M) {
        armed = true
        return true
      }
      return false
    }
    try {
      const out = await settle(saveMfa('p1', { maxEnrolledFactors: 5 }))
      expect(out.ok).toBe(false)
      await token
    } finally {
      spy.mockRestore()
    }
    expect(mocks.db.get('CI_FLAG')).toBe('1')
    expect(await fileValue('CI_FLAG')).toBe('1')
    expect(await envFile()).toContain('POSTGRES_PASSWORD=keepme')
  })
})
