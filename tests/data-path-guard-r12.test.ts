// Reviewer acceptance, round 12 (card A). The bind-source probe proves one DIRECTORY per source. What the
// panel itself sees at a finer grain (a FILE source, a mount BELOW a probed directory, a source whose
// in-container realpath leaves the data directories) passes, and a config that cannot be obtained for a
// non-parse reason (timeout, kill, buffer) silently skips every bind check.
// Live: ~/.cache/smt-tmp/rev-a/r12/live-r12.log (F1, F2), live-r12-below.log (S1).
//
// Seams used: assertComposeBinds(dockerDir, env, { run, guard, warn }); GuardDeps.readFile for
// '/proc/self/mountinfo' (the panel's own mount table); a real filesystem for symlinks.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let outside: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const run = (json: string) => async () => json
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

/** mountinfo with the same-path DATA_PATH bind plus `extra` lines (mount point, root, fstype). */
function mountinfo(extra: Array<{ point: string; root?: string; fstype?: string }>): string {
  const esc = (p: string) => p.replace(/ /g, '\\040')
  const lines = [
    `1 0 8:1 / / rw,relatime - overlay overlay rw`,
    `2 1 8:1 /var/lib/docker/containers/abc/hostname /etc/hostname rw - ext4 /dev/sda1 rw`,
    `3 1 8:1 ${esc(data)} ${esc(data)} rw,relatime - ext4 /dev/sda1 rw`,
    ...extra.map((m, i) => `${10 + i} 3 8:2 ${esc(m.root ?? '/')} ${esc(m.point)} rw,relatime - ${m.fstype ?? 'ext4'} /dev/sdb1 rw`),
  ]
  return lines.join('\n') + '\n'
}

function guard(hostView: (dir: string) => HostSees, mounts: string, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}
const sees = (hidden: string[]) => (dir: string): HostSees =>
  hidden.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes'

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r12-')))
  data = path.join(root, 'data')
  outside = path.join(root, 'outside')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'storage', 'stub'), { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(dockerDir, 'volumes', 'db', 'webhooks.sql'), 'select 1')
  fs.writeFileSync(path.join(outside, 'x.sql'), 'select 666')
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('R12-1 a FILE bind source: the panel must not see a different file than the host', () => {
  it('F1 the panel has its own mount AT the file source (another file bound over it) -> refused', async () => {
    const file = path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')
    const mounts = mountinfo([{ point: file, root: '/other/x.sql' }])
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([file])), guard: guard(() => 'yes', mounts), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('F2 the file source is a symlink whose target dir (outside the data dirs) the host does not see -> refused', async () => {
    const file = path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')
    fs.rmSync(file)
    fs.symlinkSync(path.join(outside, 'x.sql'), file)
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([file])), guard: guard(sees([outside]), mountinfo([])), warn: quiet })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('control F4: a relative symlink that stays inside the probed directory is ok', async () => {
    const dir = path.join(dockerDir, 'volumes', 'db')
    fs.renameSync(path.join(dir, 'webhooks.sql'), path.join(dir, 'real.sql'))
    fs.symlinkSync('real.sql', path.join(dir, 'webhooks.sql'))
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([path.join(dir, 'webhooks.sql')])),
        guard: guard(() => 'yes', mountinfo([])),
        warn: quiet,
      })
    ).resolves.toBeUndefined()
  })

  it('control: a plain file source with no own mount on it is ok', async () => {
    const file = path.join(dockerDir, 'volumes', 'db', 'webhooks.sql')
    await expect(
      assertComposeBinds(dockerDir, ENV, { run: run(config([file])), guard: guard(() => 'yes', mountinfo([])), warn: quiet })
    ).resolves.toBeUndefined()
  })
})

describe('R12-2 a mount in the panel BELOW a probed bind-source directory', () => {
  it('S1 a tmpfs at <bind dir>/stub that the host does not see -> refused (the stub is probed)', async () => {
    const storage = path.join(dockerDir, 'volumes', 'storage')
    const stub = path.join(storage, 'stub')
    const asked: string[] = []
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([storage])),
        guard: guard(sees([stub]), mountinfo([{ point: stub, fstype: 'tmpfs', root: '/' }]), asked),
        warn: quiet,
      })
    ).rejects.toBeInstanceOf(DataPathError)
    expect(asked).toContain(stub)
  })

  it('S1b a wrong bind two levels below the probed directory -> refused', async () => {
    const storage = path.join(dockerDir, 'volumes', 'storage')
    const deep = path.join(storage, 'stub', 'deep')
    fs.mkdirSync(deep)
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([storage])),
        guard: guard(sees([deep]), mountinfo([{ point: deep, root: '/elsewhere' }])),
        warn: quiet,
      })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('S1c a mount point with a space below the probed directory is found (mountinfo octal escapes)', async () => {
    const storage = path.join(dockerDir, 'volumes', 'storage')
    const spaced = path.join(storage, 'my bucket')
    fs.mkdirSync(spaced)
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([storage])),
        guard: guard(sees([spaced]), mountinfo([{ point: spaced, fstype: 'tmpfs' }])),
        warn: quiet,
      })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: a host submount that rides along (the host sees it) is ok', async () => {
    const storage = path.join(dockerDir, 'volumes', 'storage')
    const stub = path.join(storage, 'stub')
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([storage])),
        guard: guard(() => 'yes', mountinfo([{ point: stub, root: '/' }])),
        warn: quiet,
      })
    ).resolves.toBeUndefined()
  })

  it('control: an own mount outside every bind source (and outside the data dirs) changes nothing', async () => {
    const storage = path.join(dockerDir, 'volumes', 'storage')
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: run(config([storage])),
        guard: guard(() => 'yes', mountinfo([{ point: '/var/run/docker.sock', root: '/run/docker.sock' }])),
        warn: quiet,
      })
    ).resolves.toBeUndefined()
  })
})

describe('R12-3 no bind check silently skipped for a reason compose itself would not stop on', () => {
  const killed = () => Object.assign(new Error('Command failed: docker compose config'), { killed: true, signal: 'SIGTERM', code: null })
  const bufferFull = () => Object.assign(new Error('stdout maxBuffer length exceeded'), { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' })

  it.each([
    ['timed out / killed', killed],
    ['output over maxBuffer', bufferFull],
  ])('%s -> refused, not a warning', async (_label, error) => {
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: async () => {
          throw error()
        },
        guard: guard(() => 'yes', mountinfo([])),
        warn: quiet,
      })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: compose rejecting the file itself (exit code 1, invalid YAML) still only warns', async () => {
    const warned: string[] = []
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: async () => {
          throw Object.assign(new Error('Command failed: docker compose config\nyaml: line 3: mapping values are not allowed'), { code: 1, killed: false, signal: null })
        },
        guard: guard(() => 'yes', mountinfo([])),
        warn: (m) => warned.push(m),
      })
    ).resolves.toBeUndefined()
    expect(warned.length).toBe(1)
  })
})
