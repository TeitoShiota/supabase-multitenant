import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  POOLER_CONTAINER,
  POOLER_DB_CONTAINER,
  POOLER_DB_VOLUME,
  ensureSharedPooler,
  syncExternalDb,
  type CommandResult,
  type PoolerDeps,
} from '../src/lib/external-db-apply'
import { MetadataModel } from './helpers/pooler-metadata'
import { loadExternalDbConfig } from '../src/lib/external-db'

/**
 * Card H (#164), round 5 finding K. Class: "secrets regenerated while state that depends on them
 * survives". `pooler.env` lives under DATA_PATH; the pooler's metadata volume and container do not.
 * Postgres reads POSTGRES_PASSWORD only when it initialises a volume, so a new password next to an
 * old volume used to leave the pooler crash-looping on 28P01 for ever, behind a bare "did not
 * become ready" after 96 s.
 *
 * The fake models exactly that: the metadata database holds one password for the `supavisor` role
 * (set when the volume is first initialised, changed only by `alter role`), and the pooler is
 * healthy only if the DATABASE_URL in its env file carries that password.
 */
class FakeHost {
  meta = new MetadataModel()
  containers = new Map<string, { running: boolean; labels: Record<string, string>; args: string[] }>()
  networks = new Set<string>()
  /** The role password inside the metadata volume; null = the volume does not exist yet. */
  volumePassword: string | null = null
  tenants = new Map<string, unknown>()
  calls: Array<{ command: string; args: string[]; input?: string }> = []
  alterFails = false
  puts = 0

  constructor(private readonly dir: string) {}

  private async envFileValue(args: string[], key: string): Promise<string> {
    const file = args[args.indexOf('--env-file') + 1]
    const text = await fs.readFile(file, 'utf8')
    return new RegExp(`^${key}=(.*)$`, 'm').exec(text)?.[1] ?? ''
  }

  run: PoolerDeps['run'] = async (command, args, options) => {
    this.calls.push({ command, args, input: options?.input })
    const ok = (stdout = ''): CommandResult => ({ code: 0, stdout, stderr: '' })
    const fail = (stderr: string): CommandResult => ({ code: 1, stdout: '', stderr })
    if (command === 'openssl') {
      await fs.writeFile(args[args.indexOf('-out') + 1], 'CERT')
      await fs.writeFile(args[args.indexOf('-keyout') + 1], 'KEY')
      return ok()
    }
    const [sub, ...rest] = args
    switch (sub) {
      case 'image':
      case 'pull':
        return ok()
      case 'volume':
        return rest[0] === 'inspect' && this.volumePassword !== null ? ok('[]') : fail('No such volume')
      case 'network': {
        if (rest[0] === 'inspect') return this.networks.has(rest[1]) ? ok() : fail('No such network')
        if (rest[0] === 'create') this.networks.add(rest[1])
        return ok()
      }
      case 'inspect': {
        const name = rest[rest.length - 1]
        if (rest.includes('--format')) return ok('PATH=/usr/bin\nPOSTGRES_DB=supabase_multitenant')
        const c = this.containers.get(name)
        if (!c) return fail('No such object')
        if (rest[1].includes('Health')) return ok(await this.poolerHealth(name))
        return ok(`${c.running}|${c.labels['smbt.managed'] ?? ''}|${c.labels['smbt.config'] ?? ''}`)
      }
      case 'ps':
        return ok('')
      case 'create':
      case 'run': {
        const name = args[args.indexOf('--name') + 1]
        if (this.containers.has(name)) return fail('Conflict. The container name is already in use')
        const labels: Record<string, string> = {}
        args.forEach((a, i) => {
          if (a === '--label') {
            const [k, v] = args[i + 1].split('=')
            labels[k] = v
          }
        })
        this.containers.set(name, { running: sub === 'run', labels, args })
        // Postgres initialises the volume from POSTGRES_PASSWORD only when it is new.
        if (name === POOLER_DB_CONTAINER && this.volumePassword === null) {
          this.volumePassword = await this.envFileValue(args, 'POSTGRES_PASSWORD')
        }
        return ok('id')
      }
      case 'start': {
        const c = this.containers.get(rest[0])
        if (!c) return fail('No such container')
        c.running = true
        return ok()
      }
      case 'stop': {
        const c = this.containers.get(rest[rest.length - 1])
        if (!c) return fail('No such container')
        c.running = false
        return ok()
      }
      case 'rename': {
        const c = this.containers.get(rest[0])
        if (!c || this.containers.has(rest[1])) return fail('rename failed')
        this.containers.delete(rest[0])
        this.containers.set(rest[1], c)
        return ok()
      }
      case 'rm': {
        const gone = rest[rest.length - 1]
        return this.containers.delete(gone) ? ok() : fail(`No such container: ${gone}`)
      }
      case 'exec': {
        if (rest.includes('pg_isready')) return ok()
        if (rest.includes('psql')) {
          const target = rest[rest.indexOf('-i') + 1]
          const input = options?.input ?? ''
          if (target === POOLER_DB_CONTAINER) {
            const m = /^alter role supavisor password '([A-Za-z0-9]+)';/.exec(input)
            if (!m) return this.meta.run(input) ?? fail('fake: unmodelled metadata statement')
            if (this.alterFails) return fail('psql: FATAL: password authentication failed')
            this.volumePassword = m[1]
            return ok('ALTER ROLE')
          }
          return ok(input.startsWith('select pg_catalog.has_database_privilege') ? 't\n' : 'GRANT')
        }
        return this.curl(options?.input ?? '')
      }
    }
    return fail(`unexpected docker ${args.join(' ')}`)
  }

  /** Healthy only when the pooler's DATABASE_URL carries the password the metadata role really has. */
  private async poolerHealth(name: string): Promise<string> {
    if (name !== POOLER_CONTAINER) return 'healthy'
    const c = this.containers.get(name)!
    if (!c.running) return 'exited'
    const url = await this.envFileValue(c.args, 'DATABASE_URL')
    return new RegExp(`^ecto://supavisor:${this.volumePassword}@`).test(url) ? 'healthy' : 'unhealthy'
  }

  private curl(config: string): CommandResult {
    const method = /request = "(\w+)"/.exec(config)?.[1]
    const slug = (/url = "([^"]+)"/.exec(config)?.[1] ?? '').split('/').pop() as string
    let status = 404
    if (method === 'PUT') {
      this.puts++
      this.tenants.set(slug, true)
      status = 201
    } else if (method === 'GET') {
      status = this.tenants.has(slug) ? 200 : 404
    }
    return { code: 0, stdout: `\n${status}`, stderr: '' }
  }
}

const ON = { EXTERNAL_DB_HOST: 'db.example.test' }
const tenant = (slug: string) => ({ slug, env: { POSTGRES_PASSWORD: `pw-of-${slug}`, POSTGRES_PORT: '5432' } })

describe('external database access: lost pooler.env (#164, round 5 finding K)', () => {
  let dir: string
  let host: FakeHost
  const deps = (): PoolerDeps => ({ run: host.run, sleep: async () => undefined, env: ON, dir })
  const config = () => loadExternalDbConfig(ON)!
  const envFile = () => path.join(dir, 'pooler.env')
  const mutating = (since: number) =>
    host.calls.slice(since).filter((c) => c.command === 'docker' && ['run', 'create', 'rm', 'start', 'pull'].includes(c.args[0]))

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-k-'))
    host = new FakeHost(dir)
  })
  afterEach(async () => {
    vi.restoreAllMocks()
    await fs.rm(dir, { recursive: true, force: true })
  })

  type Env = 'present' | 'absent' | 'damaged-key-missing' | 'damaged-passwords-disagree'
  type Volume = 'new' | 'initialised-with-another-password'
  type Pooler = 'running' | 'stopped' | 'absent'

  async function arrange(envState: Env, volume: Volume, pooler: Pooler) {
    // A working install first, so there is something to lose.
    await ensureSharedPooler(config(), deps())
    if (pooler === 'stopped') host.containers.get(POOLER_CONTAINER)!.running = false
    if (pooler === 'absent') host.containers.delete(POOLER_CONTAINER)
    if (volume === 'new') {
      host.volumePassword = null
      host.containers.delete(POOLER_DB_CONTAINER)
    } else {
      host.volumePassword = 'password-from-an-older-install'
    }
    const original = await fs.readFile(envFile(), 'utf8')
    if (envState === 'absent') await fs.rm(envFile())
    if (envState === 'damaged-key-missing') await fs.writeFile(envFile(), original.replace(/^VAULT_ENC_KEY=.*\n/m, ''))
    if (envState === 'damaged-passwords-disagree') await fs.writeFile(envFile(), original.replace(/^POSTGRES_PASSWORD=.*$/m, 'POSTGRES_PASSWORD=someotherpassword'))
  }

  const envStates: Env[] = ['present', 'absent']
  const volumes: Volume[] = ['new', 'initialised-with-another-password']
  const poolers: Pooler[] = ['running', 'stopped', 'absent']
  const cells = envStates.flatMap((e) => volumes.flatMap((v) => poolers.map((p) => [e, v, p] as const)))

  it.each(cells)('pooler.env %s x volume %s x pooler %s ends healthy, never in a crash loop', async (e, v, p) => {
    await arrange(e, v, p)
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const result = await ensureSharedPooler(config(), deps())
    // The role in the volume has the password pooler-db.env holds, so the pooler can log in.
    const dbEnv = await fs.readFile(path.join(dir, 'pooler-db.env'), 'utf8')
    expect(dbEnv.trim()).toBe(`POSTGRES_PASSWORD=${host.volumePassword}`)
    expect(host.containers.get(POOLER_CONTAINER)!.running).toBe(true)
    const lostState = e === 'absent' && (v === 'initialised-with-another-password' || p !== 'absent')
    // New volume + no pooler + no file is a clean first install: nothing was lost, nothing to say.
    expect(result.secretsRegenerated).toBe(lostState)
    expect(warn.mock.calls.some((c) => String(c[0]).includes('generated again'))).toBe(lostState)
    // The password is in the warning's neighbours nowhere.
    expect(JSON.stringify(warn.mock.calls)).not.toContain(String(host.volumePassword))
  })

  it.each(['damaged-key-missing', 'damaged-passwords-disagree'] as const)(
    'a %s pooler.env is refused with the file named, before anything is changed',
    async (state) => {
      await arrange(state, 'initialised-with-another-password', 'running')
      const before = host.calls.length
      await expect(ensureSharedPooler(config(), deps())).rejects.toThrow(/pooler\.env/)
      expect(mutating(before)).toEqual([])
      expect(host.volumePassword).toBe('password-from-an-older-install')
    }
  )

  it('aligning the role password puts it on stdin, never in an argument list or an error', async () => {
    await ensureSharedPooler(config(), deps())
    const align = host.calls.filter((c) => c.args.includes('psql') && c.args.includes(POOLER_DB_CONTAINER) && (c.input ?? '').startsWith('alter role'))
    expect(align.length).toBeGreaterThan(0)
    const secret = /'([A-Za-z0-9]+)'/.exec(align[0].input!)![1]
    for (const c of host.calls) expect(c.args.join(' ')).not.toContain(secret)

    host.alterFails = true
    host.volumePassword = 'another'
    let message = ''
    await ensureSharedPooler(config(), deps()).catch((e: Error) => (message = e.message))
    expect(message).toContain(POOLER_DB_VOLUME)
    expect(message).not.toContain(secret)
  })

  it('a pooler that never becomes healthy is reported with how to find the cause and the volume', async () => {
    await ensureSharedPooler(config(), deps())
    host.volumePassword = 'x'
    host.alterFails = false
    // Healthy never: break the pooler's own login after the alignment by making alter a no-op.
    const orig = host.run
    host.run = async (c, a, o) =>
      (o?.input ?? '').startsWith('alter role') ? { code: 0, stdout: '', stderr: '' } : orig(c, a, o)
    await expect(ensureSharedPooler(config(), deps())).rejects.toThrow(
      new RegExp(`did not become ready.*docker logs ${POOLER_CONTAINER}.*${POOLER_DB_VOLUME}`)
    )
  })

  it('a lost pooler.env does not leave tenants "unchanged": each is registered again under the new vault key', async () => {
    const projects = [tenant('a-1'), tenant('b-2')]
    const first = await syncExternalDb(projects, deps())
    expect(first.registered.sort()).toEqual(['a-1', 'b-2'])
    expect((await syncExternalDb(projects, deps())).unchanged.sort()).toEqual(['a-1', 'b-2'])

    // pooler.env is lost; the pooler and its volume survive. The stored tenant rows are encrypted
    // with a key nobody has any more, and the pooler's API secret changed with the file.
    await fs.rm(envFile())
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    host.tenants.clear() // what a fresh vault key amounts to: nothing the old rows say can be used
    const putsBefore = host.puts
    const after = await syncExternalDb(projects, deps())
    expect(after.registered.sort()).toEqual(['a-1', 'b-2'])
    expect(after.unchanged).toEqual([])
    expect(host.puts - putsBefore).toBe(2)
  })

  it('markers from before the loss never count even when the API still answers 200 for the slug', async () => {
    const projects = [tenant('a-1')]
    await syncExternalDb(projects, deps())
    await fs.rm(envFile())
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    // The old pooler row is still listed (GET 200), but it is under the old vault key.
    const after = await syncExternalDb(projects, deps())
    expect(after.unchanged).toEqual([])
    expect(after.registered).toEqual(['a-1'])
  })

  it('an intact pooler.env costs one alignment and replaces nothing', async () => {
    await ensureSharedPooler(config(), deps())
    const before = host.calls.length
    const again = await ensureSharedPooler(config(), deps())
    expect(again.recreated).toBe(false)
    expect(again.secretsRegenerated).toBe(false)
    expect(mutating(before)).toEqual([])
  })
})
