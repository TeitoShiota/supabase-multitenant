// Round 12 class sweep (card A).
//
// Class 1: the panel's view at a finer grain than the directory the guard probes. Cells:
//   source kind (dir, file, missing, symlinked file, symlinked dir, symlink in an ancestor component)
//   x own mount (none, at the source, below a dir source, deep below, below a FILE's parent only,
//   a file mounted below a dir source, a space in the path, a mount that rides along).
// Class 2: the compose configuration could not be obtained. Cells: how it failed (exit 1, exit 2,
//   killed, signal, maxBuffer, ENOENT, unparseable stdout, empty stdout, not an object) x where
//   (the single run, the retry without the profile wildcard).
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds, bindDirsToProbe, dockerComposeConfig, planBindChecks } from '../src/lib/compose-binds'
import { DataPathError, ownMountPoints, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string
let outside: string
const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const run = (json: string) => async () => json
const config = (sources: string[]) =>
  JSON.stringify({ services: { db: { volumes: sources.map((source, i) => ({ type: 'bind', source, target: `/t${i}` })) } } })

function mountinfo(extra: string[]): string {
  const esc = (p: string) => p.replace(/ /g, '\\040')
  return [
    `1 0 8:1 / / rw - overlay overlay rw`,
    `3 1 8:1 ${esc(data)} ${esc(data)} rw - ext4 /dev/sda1 rw`,
    ...extra.map((p, i) => `${10 + i} 3 8:2 /x ${esc(p)} rw - ext4 /dev/sdb1 rw`),
  ].join('\n')
}
function guard(view: (dir: string) => HostSees, mounts: string, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return view(dir)
    },
  }
}
const hide = (hidden: string[]) => (dir: string): HostSees => (hidden.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes')
const call = (sources: string[], g: GuardDeps) => assertComposeBinds(dockerDir, ENV, { run: run(config(sources)), guard: g, warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r12c-')))
  data = path.join(root, 'data')
  outside = path.join(root, 'outside')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
  fs.mkdirSync(path.join(dockerDir, 'volumes', 'storage', 'stub', 'deep'), { recursive: true })
  fs.mkdirSync(path.join(outside, 'vol', 'db'), { recursive: true })
  fs.writeFileSync(path.join(dockerDir, 'volumes', 'db', 'a.sql'), 'select 1')
  fs.writeFileSync(path.join(dockerDir, 'volumes', 'db', 'b.sql'), 'select 2')
  fs.writeFileSync(path.join(outside, 'x.sql'), 'select 3')
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('class 1: own mounts relative to a bind source', () => {
  const storage = () => path.join(dockerDir, 'volumes', 'storage')
  const a = () => path.join(dockerDir, 'volumes', 'db', 'a.sql')

  it('ownMountPoints decodes octal escapes (space, tab, backslash) and ignores junk lines', () => {
    const text = '1 0 8:1 / /a\\040b rw - ext4 d rw\n2 1 8:1 / /t\\011ab rw - ext4 d rw\n3 1 8:1 / /back\\134slash rw - ext4 d rw\nnot a mountinfo line\n\n'
    expect(ownMountPoints(text)).toEqual(['/a b', '/t\tab', '/back\\slash'])
  })

  it('a mount strictly below a dir source is probed (asked about), a host that does not see it refuses', async () => {
    const stub = path.join(storage(), 'stub')
    const asked: string[] = []
    await expect(call([storage()], guard(hide([stub]), mountinfo([stub]), asked))).rejects.toBeInstanceOf(DataPathError)
    expect(asked).toContain(stub)
  })

  it('every mount below the source is probed, the shallow and the deep one', async () => {
    const stub = path.join(storage(), 'stub')
    const deep = path.join(stub, 'deep')
    const asked: string[] = []
    await call([storage()], guard(() => 'yes', mountinfo([stub, deep]), asked))
    expect(asked).toEqual(expect.arrayContaining([stub, deep]))
    await expect(call([storage()], guard(hide([deep]), mountinfo([stub, deep])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a mount whose host view is unknown refuses (fail closed)', async () => {
    const stub = path.join(storage(), 'stub')
    await expect(call([storage()], guard((d) => (d === stub ? 'unknown' : 'yes'), mountinfo([stub])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a mount with a space in its path is found', async () => {
    const spaced = path.join(storage(), 'my bucket')
    fs.mkdirSync(spaced)
    await expect(call([storage()], guard(hide([spaced]), mountinfo([spaced])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a mount AT a file source is refused, whatever the host says (a file cannot be probed)', async () => {
    await expect(call([a()], guard(() => 'yes', mountinfo([a()])))).rejects.toThrow(/own mount|mounted/i)
  })

  it('a FILE mounted somewhere below a dir source is refused too', async () => {
    await expect(call([path.join(dockerDir, 'volumes', 'db')], guard(() => 'yes', mountinfo([a()])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a mount below a FILE source\'s parent, but not at the file, does not concern the service', async () => {
    const stub = path.join(storage(), 'stub')
    await expect(call([a()], guard(() => 'yes', mountinfo([stub])))).resolves.toBeUndefined()
  })

  it('a mount ABOVE the source (the DATA_PATH bind itself) is not a mount below it: only the source dir is asked', async () => {
    const asked: string[] = []
    await call([storage()], guard(() => 'yes', mountinfo([]), asked))
    expect(asked).toEqual([storage()])
  })

  it('a mount outside every bind source changes nothing', async () => {
    await expect(call([storage()], guard(() => 'yes', mountinfo(['/var/run/docker.sock', '/proc', '/sys'])))).resolves.toBeUndefined()
  })

  it('a mount below a name that merely shares a prefix is not below the source', async () => {
    const sibling = `${storage()}-old`
    fs.mkdirSync(path.join(sibling, 'm'), { recursive: true })
    const asked: string[] = []
    await call([storage()], guard(() => 'yes', mountinfo([path.join(sibling, 'm')]), asked))
    expect(asked).not.toContain(path.join(sibling, 'm'))
  })

  it('unreadable mountinfo in a container refuses instead of skipping the check', async () => {
    const g = guard(() => 'yes', '')
    g.readFile = (p) => {
      if (p === '/proc/self/mountinfo') throw new Error('EACCES')
      return ''
    }
    await expect(call([storage()], g)).rejects.toBeInstanceOf(DataPathError)
  })

  it('more mounts below the source than the cap refuses without probing them all', async () => {
    const many: string[] = []
    for (let i = 0; i < 70; i++) {
      const d = path.join(storage(), `m${i}`)
      fs.mkdirSync(d)
      many.push(d)
    }
    const asked: string[] = []
    await expect(call([storage()], guard(() => 'yes', mountinfo(many), asked))).rejects.toBeInstanceOf(DataPathError)
    expect(asked).toHaveLength(0)
  })
})

describe('class 1: symlinks the panel resolves and the host resolves on its own', () => {
  it('a file source that is a symlink out of the data dirs: the target directory is probed', async () => {
    const file = path.join(dockerDir, 'volumes', 'db', 'a.sql')
    fs.rmSync(file)
    fs.symlinkSync(path.join(outside, 'x.sql'), file)
    const asked: string[] = []
    await call([file], guard(() => 'yes', mountinfo([]), asked))
    expect(asked).toContain(outside)
    await expect(call([file], guard(hide([outside]), mountinfo([])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a DIR source that is a symlink out of the data dirs: the target is probed', async () => {
    const link = path.join(dockerDir, 'volumes', 'linked')
    fs.symlinkSync(path.join(outside, 'vol'), link)
    await expect(call([link], guard(hide([path.join(outside, 'vol')]), mountinfo([])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a symlink in an ANCESTOR component of the source: the resolved location is probed', async () => {
    fs.rmSync(path.join(dockerDir, 'volumes', 'db'), { recursive: true })
    fs.symlinkSync(path.join(outside, 'vol', 'db'), path.join(dockerDir, 'volumes', 'db'))
    const src = path.join(dockerDir, 'volumes', 'db')
    await expect(call([src], guard(hide([path.join(outside, 'vol')]), mountinfo([])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a mount below the RESOLVED directory counts as below the source', async () => {
    const link = path.join(dockerDir, 'volumes', 'linked')
    fs.symlinkSync(path.join(outside, 'vol'), link)
    const real = path.join(outside, 'vol', 'db')
    await expect(call([link], guard(hide([real]), mountinfo([real])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('a symlink that stays inside the data dirs adds no new directory', () => {
    const dir = path.join(dockerDir, 'volumes', 'db')
    fs.symlinkSync('a.sql', path.join(dir, 'link.sql'))
    expect(bindDirsToProbe([path.join(dir, 'link.sql')], [data, dockerDir])).toEqual([dir])
  })

  it('a symlink loop and a dangling link give no crash and no resolved extra', () => {
    const loopA = path.join(dockerDir, 'volumes', 'loopa')
    const loopB = path.join(dockerDir, 'volumes', 'loopb')
    fs.symlinkSync(loopB, loopA)
    fs.symlinkSync(loopA, loopB)
    expect(() => bindDirsToProbe([loopA, loopB], [data, dockerDir])).not.toThrow()
    const dangling = path.join(dockerDir, 'volumes', 'dangling')
    fs.symlinkSync('/nonexistent-smt-target', dangling)
    expect(bindDirsToProbe([dangling], [data, dockerDir])).toEqual([])
    expect(planBindChecks([dangling], [data, dockerDir], []).refusals).toHaveLength(1)
  })

  it('a source outside the data dirs that is a symlink is still the operator\'s choice: not probed', () => {
    const link = path.join(root, 'operator-link')
    fs.symlinkSync(path.join(outside, 'vol'), link)
    expect(bindDirsToProbe([link], [data, dockerDir])).toEqual([])
  })

  it('a missing source is probed through its nearest existing ancestor (unchanged)', () => {
    const missing = path.join(dockerDir, 'volumes', 'nope', 'deeper')
    expect(planBindChecks([missing], [data, dockerDir], []).dirs).toEqual([missing])
  })
})

describe('class 2: the compose configuration could not be obtained', () => {
  const failure = (props: Record<string, unknown>, message = 'Command failed: docker compose config') => () => Object.assign(new Error(message), props)
  const refuses = async (runner: () => Promise<string>) =>
    assertComposeBinds(dockerDir, ENV, { run: runner, guard: guard(() => 'yes', mountinfo([])), warn: quiet })

  it.each([
    ['exit 2', { code: 2 }],
    ['exit 125', { code: 125 }],
    ['killed', { killed: true, signal: 'SIGTERM', code: null }],
    ['a signal', { signal: 'SIGKILL', code: null }],
    ['maxBuffer', { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }],
    ['docker missing', { code: 'ENOENT' }],
    ['no code at all', {}],
  ])('%s -> refused', async (_label, props) => {
    await expect(
      refuses(async () => {
        throw failure(props)()
      })
    ).rejects.toBeInstanceOf(DataPathError)
  })

  it.each([
    ['empty output', ''],
    ['not JSON', 'services:\n  db: {}'],
    ['JSON that is not an object', '[1,2]'],
    ['JSON null', 'null'],
  ])('%s from a SUCCESSFUL run -> refused', async (_label, stdout) => {
    await expect(refuses(async () => stdout)).rejects.toBeInstanceOf(DataPathError)
  })

  it('exit 1 (compose rejects the file itself: invalid YAML, missing variable) still only warns', async () => {
    const warned: string[] = []
    await expect(
      assertComposeBinds(dockerDir, ENV, {
        run: async () => {
          throw failure({ code: 1, killed: false, signal: null }, 'Command failed\nyaml: line 3')()
        },
        guard: guard(() => 'yes', mountinfo([])),
        warn: (m) => warned.push(m),
      })
    ).resolves.toBeUndefined()
    expect(warned).toHaveLength(1)
  })

  describe('dockerComposeConfig retries without the wildcard only when compose rejected the flag', () => {
    const calls: string[][] = []
    const exec = (script: Array<Error | string>) => async (_cmd: string, args: string[]) => {
      calls.push(args)
      const next = script.shift()
      if (next instanceof Error) throw next
      return { stdout: next ?? '' }
    }
    beforeEach(() => {
      calls.length = 0
    })

    it('exit 1 on the wildcard run -> retried without it', async () => {
      const out = await dockerComposeConfig(dockerDir, ENV, exec([failure({ code: 1 })(), '{"services":{}}']))
      expect(out).toBe('{"services":{}}')
      expect(calls).toHaveLength(2)
      expect(calls[0]).toContain('*')
      expect(calls[1]).not.toContain('*')
    })

    it.each([
      ['killed', { killed: true, signal: 'SIGTERM', code: null }],
      ['maxBuffer', { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }],
      ['exit 2', { code: 2 }],
    ])('%s on the wildcard run -> no second run, the error goes up', async (_l, props) => {
      await expect(dockerComposeConfig(dockerDir, ENV, exec([failure(props)(), '{}']))).rejects.toMatchObject(props)
      expect(calls).toHaveLength(1)
    })

    it('both runs exit 1 -> the error of the second goes up', async () => {
      await expect(dockerComposeConfig(dockerDir, ENV, exec([failure({ code: 1 }, 'first')(), failure({ code: 1 }, 'second')()]))).rejects.toThrow('second')
    })
  })
})
