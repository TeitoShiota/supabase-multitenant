import { vi } from 'vitest'
import { assertThrowawayDatabase } from './guard'

// Before anything can open a connection: this suite truncates every table it finds.
assertThrowawayDatabase(process.env.ISOLATION_DATABASE_URL, process.env.DATABASE_URL)

/**
 * Replaces only the two edges the suite must not cross: who is signed in (Auth.js) and the host
 * shell/Docker. Everything between them (route handlers, access checks, Prisma, SQL) is real.
 */
interface IsoState {
  user: null | { id: string; email: string; role: string }
  shell: string[]
}
const g = globalThis as unknown as { __iso?: IsoState }
g.__iso ??= { user: null, shell: [] }
const state = g.__iso

vi.mock('@/auth', () => ({
  auth: async () =>
    state.user
      ? {
          user: { id: state.user.id, email: state.user.email, name: null, role: state.user.role },
          expires: new Date(Date.now() + 3600_000).toISOString(),
        }
      : null,
  handlers: {
    GET: async () => new Response(null, { status: 204 }),
    POST: async () => new Response(null, { status: 204 }),
  },
  signIn: async () => undefined,
  signOut: async () => undefined,
}))

function record(kind: string, args: unknown[]) {
  state.shell.push(`${kind}: ${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ').slice(0, 200)}`)
}

function fakeChild(kind: string, args: unknown[]) {
  record(kind, args)
  const cb = args.find((a) => typeof a === 'function') as undefined | ((...x: unknown[]) => void)
  // Fail closed: a handler that reaches the shell gets an error, never a real container.
  const err = Object.assign(new Error(`isolation suite: ${kind} blocked`), { code: 1 })
  if (cb) queueMicrotask(() => cb(err, '', ''))
  return { on: () => undefined, stdout: { on: () => undefined }, stderr: { on: () => undefined }, kill: () => undefined }
}

const cp = {
  exec: (...a: unknown[]) => fakeChild('exec', a),
  execFile: (...a: unknown[]) => fakeChild('execFile', a),
  spawn: (...a: unknown[]) => fakeChild('spawn', a),
  execSync: (...a: unknown[]) => {
    record('execSync', a)
    throw new Error('isolation suite: execSync blocked')
  },
  execFileSync: (...a: unknown[]) => {
    record('execFileSync', a)
    throw new Error('isolation suite: execFileSync blocked')
  },
  spawnSync: (...a: unknown[]) => {
    record('spawnSync', a)
    return { status: 1, stdout: '', stderr: 'blocked', error: new Error('blocked') }
  },
}
vi.mock('child_process', () => ({ ...cp, default: cp }))
vi.mock('node:child_process', () => ({ ...cp, default: cp }))

// A denied request must not reach the network either (AI relay, Studio proxy, webhooks, ...).
vi.stubGlobal('fetch', async (input: unknown) => {
  state.shell.push(`fetch: ${typeof input === 'string' ? input : String((input as { url?: string })?.url ?? input)}`.slice(0, 200))
  throw new Error('isolation suite: network blocked')
})

// Whatever a handler writes lands in a throwaway directory, never under /etc or /data.
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
const scratch = mkdtempSync(join(tmpdir(), 'smt-isolation-data-'))
process.env.DATA_PATH = scratch
process.env.TRAEFIK_DYNAMIC_PATH = join(scratch, 'traefik')
process.env.AUTH_URL = 'https://panel.test'
process.env.NEXTAUTH_URL = 'https://panel.test'
delete process.env.BACKUP_CRON_TOKEN
// production mode: project/backup paths come from DATA_PATH (above), never from the working directory.
process.env.SUPABASE_MULTITENANT_MODE = 'production'
