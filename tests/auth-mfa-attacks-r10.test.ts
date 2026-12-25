import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { promisify } from 'node:util'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack cases (round 10). Two classes, both seen on a live preview.
 *
 * A. The `status` column is not evidence that auth is running. A project is `active` from the moment
 *    it is created, long before its first deploy; it stays `active` when its containers were stopped
 *    outside the panel; and a pause writes `paused` only after it has released the project's
 *    lifecycle slot. In each case a save ran `up -d --no-deps auth` and left auth running alone with
 *    no database (restart policy `unless-stopped`, so it crash-loops).
 *
 * B. A step fails after the files are written. A failed record write left the new values on disk
 *    with auth not recreated, and a failed recreate was reported as "The project is being deleted;
 *    nothing was changed" although docker-compose.yml, .env and the records had all changed.
 *
 * Docker is faked at the process boundary and keeps state: which services exist and which run. It
 * answers `docker compose ps` (with -a, -q, --services, --status, --filter status=, --format json)
 * and `config --services`. If the fix asks Docker another way, extend the fake, not the assertions.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectUpdate: vi.fn(),
  upsert: vi.fn(),
  effective: vi.fn(),
  calls: [] as string[],
  dir: '',
  created: new Set<string>(),
  running: new Set<string>(),
  /** Return an error text to make that compose call fail. */
  fail: null as null | ((args: string) => string | null),
  /** A bare `stop` waits for this before it takes effect. */
  stopGate: null as null | Promise<void>,
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: mocks.projectFind, update: mocks.projectUpdate },
    projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}))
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
  const SERVICES = ['db', 'auth', 'rest']

  function ps(words: string[]): string {
    let all = false
    let status: string | null = null
    const names: string[] = []
    for (let i = 0; i < words.length; i++) {
      const w = words[i]
      if (w === '-a' || w === '--all') all = true
      else if (w === '--status') status = words[++i] ?? null
      else if (w.startsWith('--status=')) status = w.slice('--status='.length)
      else if (w === '--filter') {
        const v = words[++i] ?? ''
        if (v.startsWith('status=')) status = v.slice('status='.length)
      } else if (w.startsWith('--filter=status=')) status = w.slice('--filter=status='.length)
      else if (w === '--format') i++
      else if (!w.startsWith('-')) names.push(w)
    }
    const rows = [...mocks.created]
      .filter((s) => names.length === 0 || names.includes(s))
      .map((s) => ({ Service: s, Name: `acme-${s}`, State: mocks.running.has(s) ? 'running' : 'exited' }))
      .filter((r) => (status ? r.State === status : all || r.State === 'running'))
    if (words.includes('--services')) return rows.map((r) => r.Service).join('\n')
    if (words.includes('-q') || words.includes('--quiet')) return rows.map((r) => `id-${r.Service}`).join('\n')
    if (words.some((w) => w.includes('json'))) {
      return rows
        .map((r) => JSON.stringify({ ...r, Status: r.State === 'running' ? 'Up 2 minutes' : 'Exited (0)', Health: '' }))
        .join('\n')
    }
    return ['NAME SERVICE STATUS', ...rows.map((r) => `${r.Name} ${r.Service} ${r.State}`)].join('\n')
  }

  async function run(cmd: string): Promise<{ stdout: string; stderr: string }> {
    const args = cmd.replace(/^docker compose /, '').replace(/['"]/g, '')
    mocks.calls.push(args)
    const failure = mocks.fail?.(args)
    if (failure) {
      throw Object.assign(new Error(`Command failed: docker compose ${args}\n${failure}`), { code: 1, stderr: failure })
    }
    const [verb, ...rest] = args.split(/\s+/)
    const named = rest.filter((w) => !w.startsWith('-'))
    if (verb === 'config') return { stdout: SERVICES.join('\n') + '\n', stderr: '' }
    if (verb === 'ps') return { stdout: ps(rest), stderr: '' }
    if (verb === 'up' || verb === 'restart') {
      for (const s of named.length > 0 ? named : SERVICES) {
        mocks.created.add(s)
        mocks.running.add(s)
      }
    } else if (verb === 'start') {
      for (const s of named.length > 0 ? named : [...mocks.created]) mocks.running.add(s)
    } else if (verb === 'stop') {
      if (named.length === 0 && mocks.stopGate) await mocks.stopGate
      if (named.length === 0) mocks.running.clear()
      else named.forEach((s) => mocks.running.delete(s))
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

import { saveMfa, saveProvider } from '@/lib/auth-provider-settings'
import { pauseProject } from '@/lib/project'
import { runExclusiveChange } from '@/lib/service-groups'

const E = 'GOTRUE_MFA_TOTP_ENROLL_ENABLED'
const V = 'GOTRUE_MFA_TOTP_VERIFY_ENABLED'
const M = 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'
const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`
const ENV = 'POSTGRES_PASSWORD=keepme\nJWT_SECRET=old\n'
const RENDER = { [E]: 'true', [V]: 'true', [M]: '3' }
const API = [{ key: 'API_EXTERNAL_URL', value: 'https://api.example.test' }]
const ALL = { totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 3 }
const GITHUB_OFF = { provider: 'github', enabled: false } as const

const docker = () => path.join(mocks.dir, 'acme', 'docker')
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const starts = () => mocks.calls.filter((c) => /^(up|start|restart)\b/.test(c))
const files = async () => ({
  compose: await fsp.readFile(path.join(docker(), 'docker-compose.yml'), 'utf8'),
  env: await fsp.readFile(path.join(docker(), '.env'), 'utf8'),
})

type Outcome = { ok: boolean; status?: number; error?: string; thrown?: boolean }
/** A save that throws reaches the caller as a 500; treat it as a refusal with that status. */
const settle = (p: Promise<unknown>): Promise<Outcome> =>
  p.then(
    (r) => r as Outcome,
    (e) => ({ ok: false, status: 500, error: e instanceof Error ? e.message : String(e), thrown: true })
  )

let status = 'active'

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'smt-mfa-r10-'))
  await fsp.mkdir(docker(), { recursive: true })
  await fsp.writeFile(path.join(docker(), 'docker-compose.yml'), COMPOSE)
  await fsp.writeFile(path.join(docker(), '.env'), ENV)
  mocks.calls.length = 0
  mocks.fail = null
  mocks.stopGate = null
  // A deployed, running project unless the test says otherwise.
  mocks.created = new Set(['db', 'auth', 'rest'])
  mocks.running = new Set(['db', 'auth', 'rest'])
  status = 'active'
  mocks.upsert.mockReset().mockResolvedValue(undefined)
  mocks.effective.mockReset().mockResolvedValue(RENDER)
  mocks.projectFind.mockReset().mockImplementation(async () => ({ id: 'p1', slug: 'acme', status, envVars: API }))
  mocks.projectUpdate.mockReset().mockImplementation(async ({ data }: { data: { status?: string } }) => {
    if (data.status) status = data.status
    return {}
  })
})

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true })
})

const SAVES: Array<[string, () => Promise<unknown>]> = [
  ['MFA save', () => saveMfa('p1', { maxEnrolledFactors: 3 })],
  ['provider save', () => saveProvider('p1', GITHUB_OFF)],
]

describe('round 10 class A: status "active" while auth is not running', () => {
  for (const [name, save] of SAVES) {
    it(`a project that was created but never deployed: a ${name} starts no container`, async () => {
      mocks.created = new Set()
      mocks.running = new Set()
      const before = await files()
      const r = await settle(save())
      expect(starts()).toEqual([])
      expect([...mocks.running]).toEqual([])
      if (!r.ok) expect(await files()).toEqual(before)
    })

    it(`containers stopped outside the panel (status still active): a ${name} does not start auth alone`, async () => {
      mocks.running = new Set()
      const before = await files()
      const r = await settle(save())
      expect(starts()).toEqual([])
      expect([...mocks.running]).toEqual([])
      if (!r.ok) expect(await files()).toEqual(before)
    })

    it(`a ${name} sent while a pause is stopping the project leaves it stopped`, async () => {
      let release!: () => void
      mocks.stopGate = new Promise<void>((r) => (release = r))
      // The status write is a database round trip that lands after the stop has returned.
      mocks.projectUpdate.mockImplementation(async ({ data }: { data: { status?: string } }) => {
        await sleep(50)
        if (data.status) status = data.status
        return {}
      })

      const pause = pauseProject('p1')
      await sleep(20)
      const saving = settle(save())
      await sleep(20)
      release()
      const [paused] = await Promise.all([pause, saving])

      expect(paused.success).toBe(true)
      expect(status).toBe('paused')
      expect([...mocks.running]).toEqual([])
    })
  }

  it('control: on a running project an MFA save recreates auth exactly once', async () => {
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r.ok).toBe(true)
    expect(starts()).toEqual(['up -d --no-deps auth'])
  })
})

describe('round 10 class B: a step fails after the files are written', () => {
  // Complete or unchanged: the files auth is started from may only differ from before when auth was
  // recreated from them. Either undo the files, or do not let the record write stand in the way.
  const RECORD_FAILURES: Array<[string, () => void]> = [
    ['the first record write fails', () => mocks.upsert.mockRejectedValue(new Error('db down'))],
    [
      'the second record write fails',
      () => mocks.upsert.mockResolvedValueOnce(undefined).mockRejectedValue(new Error('db down')),
    ],
  ]
  for (const [name, arrange] of RECORD_FAILURES) {
    it(`${name}: the files changed only if auth was recreated from them`, async () => {
      const before = await files()
      arrange()
      const r = await settle(saveMfa('p1', ALL))
      const after = await files()
      const changed = after.compose !== before.compose || after.env !== before.env
      expect(starts().length > 0).toBe(changed)
      if (changed) expect(r.error ?? '').not.toMatch(/nothing was changed/i)
    })
  }

  const RECREATE_FAILURES: Array<[string, (args: string) => string | null]> = [
    ['`up -d --no-deps auth` fails', (a) => (a.startsWith('up ') ? 'Error response from daemon: port is already allocated' : null)],
    ['listing the services fails', (a) => (a.startsWith('config') ? 'yaml: line 3: did not find expected key' : null)],
  ]
  for (const [name, fail] of RECREATE_FAILURES) {
    it(`${name}: an MFA save does not report a delete, or "nothing was changed" over changed files`, async () => {
      const before = await files()
      mocks.fail = fail
      const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
      expect(r.ok).toBe(false)
      expect(r.error ?? '').not.toMatch(/delet/i)
      expect(r.status).toBeGreaterThanOrEqual(500)
      if (/nothing was changed/i.test(r.error ?? '')) expect(await files()).toEqual(before)
    })
  }

  it('`up -d --no-deps auth` fails: a provider save does not report a delete', async () => {
    mocks.fail = (a) => (a.startsWith('up ') ? 'Error response from daemon: port is already allocated' : null)
    const r = await settle(saveProvider('p1', GITHUB_OFF))
    expect(r.ok).toBe(false)
    expect(r.error ?? '').not.toMatch(/delet/i)
    expect(r.status).toBeGreaterThanOrEqual(500)
  })

  it('control: a delete that holds the project is still reported as a delete, with nothing written', async () => {
    const before = await files()
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    const del = runExclusiveChange(docker(), () => gate, { hold: true })
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    release()
    await del
    expect(r).toMatchObject({ ok: false, status: 409 })
    expect(r.error ?? '').toMatch(/delet/i)
    expect(await files()).toEqual(before)
  })

  it('control: after a failed recreate, the same save sent again recreates auth', async () => {
    mocks.fail = (a) => (a.startsWith('up ') ? 'Error response from daemon: port is already allocated' : null)
    await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    mocks.fail = null
    mocks.calls.length = 0
    const r = await settle(saveMfa('p1', { maxEnrolledFactors: 3 }))
    expect(r.ok).toBe(true)
    expect(starts()).toEqual(['up -d --no-deps auth'])
  })
})
