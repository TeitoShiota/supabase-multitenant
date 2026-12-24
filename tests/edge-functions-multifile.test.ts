import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync, existsSync, lstatSync } from 'node:fs'
import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { makeProjectDir } from './helpers/project-dir'
import { ENV_DATA_PATH, ENV_MODE } from '../src/lib/paths'
import {
  EdgeFunctionError,
  deleteFunction,
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
  functionsDir,
  listFunctionFiles,
  listFunctions,
  sharedInfo,
  uploadLimits,
} from '../src/lib/edge-functions'
import { buildTgz } from './helpers/tar'

let dataDir: string

beforeEach(() => {
  process.env[ENV_MODE] = 'production'
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'fns-multi-'))
  process.env[ENV_DATA_PATH] = dataDir
  makeProjectDir(dataDir, 'p-1', 'p-slow', 'p-fast')
})

afterEach(() => {
  vi.restoreAllMocks()
  delete process.env.FUNCTIONS_MAX_UPLOAD_BYTES
})

const CORS = "export const corsHeaders = { 'Access-Control-Allow-Origin': '*' }\n"
const HELLO = "import { corsHeaders } from '../_shared/cors.ts'\nDeno.serve(() => new Response('hi', { headers: corsHeaders }))\n"

/** Every path under the project's docker/volumes, relative, sorted: the on-disk footprint. */
function footprint(slug: string): string[] {
  const root = path.dirname(functionsDir(slug))
  const out: string[] = []
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      out.push(path.relative(root, full) + (entry.isDirectory() ? '/' : ''))
      if (entry.isDirectory()) walk(full)
    }
  }
  if (existsSync(root)) walk(root)
  return out.sort()
}

describe('multi-file function with _shared (the Supabase CLI layout)', () => {
  it('stores a function that imports ../_shared/cors.ts where the runtime resolves it', async () => {
    await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: CORS }]))
    const fn = await deployFunctionArchive(
      'p-1',
      'hello',
      buildTgz([
        { path: './', type: '5' },
        { path: './index.ts', data: HELLO },
        { path: './lib/format.ts', data: 'export const fmt = (s: string) => s\n' },
      ])
    )
    expect(fn).toMatchObject({ name: 'hello', replaced: false, files: 2 })

    const dir = path.join(functionsDir('p-1'), 'hello')
    expect(readFileSync(path.join(dir, 'index.ts'), 'utf8')).toBe(HELLO)
    expect(readFileSync(path.join(dir, 'lib', 'format.ts'), 'utf8')).toContain('fmt')
    // The import in index.ts is `../_shared/cors.ts`: resolve it exactly as the runtime would.
    const imported = path.resolve(dir, '../_shared/cors.ts')
    expect(readFileSync(imported, 'utf8')).toBe(CORS)
    // `_shared` is a sibling of the function folders, and is not itself listed as a function.
    expect(readdirSync(functionsDir('p-1')).sort()).toEqual(['_shared', 'hello'])
    expect((await listFunctions('p-1')).map((f) => f.name)).toEqual(['hello'])
    expect(await listFunctionFiles('p-1', 'hello')).toEqual(['index.ts', 'lib/format.ts'])
  })

  it('leaves no staging folder next to or inside the functions volume', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: HELLO }]))
    await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: CORS }]))
    expect(footprint('p-1')).toEqual([
      'functions/',
      'functions/_shared/',
      'functions/_shared/cors.ts',
      'functions/hello/',
      'functions/hello/index.ts',
    ])
  })

  it('replaces the whole function folder, so files from the last deploy disappear', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v1' }, { path: 'old.ts', data: 'old' }]))
    const second = await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v2' }]))
    expect(second.replaced).toBe(true)
    expect(await listFunctionFiles('p-1', 'hello')).toEqual(['index.ts'])
  })

  it('a multi-file deploy replaces a function that was deployed as a single index.ts, and back', async () => {
    await deployFunction('p-1', 'hello', 'Deno.serve(() => new Response("single"))')
    const multi = await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: HELLO }, { path: 'a.ts', data: 'a' }]))
    expect(multi.replaced).toBe(true)
    const single = await deployFunction('p-1', 'hello', 'Deno.serve(() => new Response("single again"))')
    expect(single.replaced).toBe(true)
    // The single-file path keeps its old behaviour: it writes index.ts and leaves other files alone.
    expect(await listFunctionFiles('p-1', 'hello')).toEqual(['a.ts', 'index.ts'])
    await deleteFunction('p-1', 'hello')
    expect(await listFunctions('p-1')).toEqual([])
  })

  it('requires an index.ts at the archive root, and keeps the previous version', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'keep me' }]))
    for (const entries of [
      [{ path: 'main.ts', data: 'x' }],
      [{ path: 'hello/index.ts', data: 'x' }], // the archive was made one level too high
      [{ path: 'index.ts', type: '5' as const }], // index.ts as a directory
      [],
    ]) {
      await expect(deployFunctionArchive('p-1', 'hello', buildTgz(entries))).rejects.toThrow(/index\.ts/)
    }
    expect(readFileSync(path.join(functionsDir('p-1'), 'hello', 'index.ts'), 'utf8')).toBe('keep me')
    expect(footprint('p-1')).toEqual(['functions/', 'functions/hello/', 'functions/hello/index.ts'])
  })

  it('rejects an archive whose paths traverse, writes nothing, and leaves the old version alone', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'keep me' }]))
    const before = footprint('p-1')
    for (const bad of ['../../evil.ts', '../evil.ts', '../_shared/evil.ts', '/tmp/evil.ts', 'a/../../../evil.ts']) {
      await expect(
        deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'x' }, { path: bad, data: 'evil' }])),
        bad
      ).rejects.toMatchObject({ status: 400 })
      await expect(deploySharedArchive('p-1', buildTgz([{ path: bad, data: 'evil' }])), bad).rejects.toMatchObject({
        status: 400,
      })
    }
    expect(footprint('p-1')).toEqual(before)
    expect(existsSync(path.join(dataDir, 'evil.ts'))).toBe(false)
    expect(readFileSync(path.join(functionsDir('p-1'), 'hello', 'index.ts'), 'utf8')).toBe('keep me')
  })

  it('rejects symlink, hard link and device entries', async () => {
    for (const type of ['2', '1', '3']) {
      await expect(
        deployFunctionArchive(
          'p-1',
          'hello',
          buildTgz([{ path: 'index.ts', data: 'x' }, { path: 'passwd', type, linkname: '/etc/passwd' }])
        )
      ).rejects.toThrow(/unsupported type/)
    }
    expect(footprint('p-1')).toEqual([])
  })

  it('refuses unsafe, reserved and underscore names, never touching _shared', async () => {
    const tgz = buildTgz([{ path: 'index.ts', data: 'x' }])
    for (const bad of ['_shared', 'main', '../_shared', '..', 'a/b', 'Hello', '', '-x', 'x'.repeat(64), '_x']) {
      await expect(deployFunctionArchive('p-1', bad, tgz), bad).rejects.toThrow(EdgeFunctionError)
    }
    await expect(deployFunctionArchive('p-1', undefined as unknown as string, tgz)).rejects.toThrow(EdgeFunctionError)
    expect(footprint('p-1')).toEqual([])
  })

  it('enforces the size limit on the total, with the limit in the message', async () => {
    process.env.FUNCTIONS_MAX_UPLOAD_BYTES = '2048'
    const tgz = buildTgz([{ path: 'index.ts', data: 'x'.repeat(1500) }, { path: 'b.ts', data: 'y'.repeat(1500) }])
    await expect(deployFunctionArchive('p-1', 'hello', tgz)).rejects.toMatchObject({
      status: 413,
      message: expect.stringContaining('2 KiB'),
    })
    expect(footprint('p-1')).toEqual([])
  })
})

describe('upload limit configuration', () => {
  it('defaults to 20 MiB and clamps a configured value to 1 KiB..64 MiB', () => {
    const mib = 1024 * 1024
    expect(uploadLimits({}).maxBytes).toBe(20 * mib)
    expect(uploadLimits({ FUNCTIONS_MAX_UPLOAD_BYTES: String(5 * mib) }).maxBytes).toBe(5 * mib)
    expect(uploadLimits({ FUNCTIONS_MAX_UPLOAD_BYTES: '1' }).maxBytes).toBe(1024)
    expect(uploadLimits({ FUNCTIONS_MAX_UPLOAD_BYTES: String(10 ** 12) }).maxBytes).toBe(64 * mib)
  })

  it('ignores garbage instead of disabling the limit', () => {
    for (const bad of ['', 'abc', '-5', '1e9', '0x10', '  ', 'Infinity', 'NaN', '20MiB', '0']) {
      expect(uploadLimits({ FUNCTIONS_MAX_UPLOAD_BYTES: bad }).maxBytes, JSON.stringify(bad)).toBe(20 * 1024 * 1024)
    }
  })
})

describe('_shared', () => {
  it('merges into the existing _shared by default and replaces it with replace', async () => {
    await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: CORS }, { path: 'db/pool.ts', data: 'pool' }]))
    const merged = await deploySharedArchive('p-1', buildTgz([{ path: 'auth.ts', data: 'auth' }, { path: 'cors.ts', data: 'cors2' }]))
    expect(merged).toMatchObject({ files: 2, totalFiles: 3, replaced: true, mode: 'merge' })
    const shared = path.join(functionsDir('p-1'), '_shared')
    expect(readFileSync(path.join(shared, 'cors.ts'), 'utf8')).toBe('cors2')
    expect(readFileSync(path.join(shared, 'db', 'pool.ts'), 'utf8')).toBe('pool')
    expect(readFileSync(path.join(shared, 'auth.ts'), 'utf8')).toBe('auth')

    const replaced = await deploySharedArchive('p-1', buildTgz([{ path: 'only.ts', data: 'only' }]), { replace: true })
    expect(replaced).toMatchObject({ files: 1, totalFiles: 1, replaced: true, mode: 'replace' })
    expect(readdirSync(shared)).toEqual(['only.ts'])
    expect(await sharedInfo('p-1')).toMatchObject({ files: 1, sizeBytes: 4 })
  })

  it('sharedInfo is null when there is no _shared', async () => {
    expect(await sharedInfo('p-1')).toBeNull()
  })

  it('refuses an empty archive rather than wiping _shared', async () => {
    await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: CORS }]))
    await expect(deploySharedArchive('p-1', buildTgz([]), { replace: true })).rejects.toThrow(/no files/)
    expect(await sharedInfo('p-1')).toMatchObject({ files: 1 })
  })

  it('does not write through a symlink or a non-directory that is already in _shared', async () => {
    const outside = mkdtempSync(path.join(os.tmpdir(), 'outside-'))
    writeFileSync(path.join(outside, 'secret.txt'), 'untouched')
    const shared = path.join(functionsDir('p-1'), '_shared')
    /** A `_shared` holding every hostile shape at once: file symlink, directory symlink, plain file. */
    const plantHostileShared = () => {
      mkdirSync(shared, { recursive: true })
      for (const name of ['link.ts', 'dirlink', 'file']) rmSync(path.join(shared, name), { recursive: true, force: true })
      symlinkSync(path.join(outside, 'secret.txt'), path.join(shared, 'link.ts'))
      symlinkSync(outside, path.join(shared, 'dirlink'))
      writeFileSync(path.join(shared, 'file'), 'a file')
    }

    // A file named like the symlink replaces the link itself; the target is untouched.
    plantHostileShared()
    await deploySharedArchive('p-1', buildTgz([{ path: 'link.ts', data: 'overwritten' }]))
    expect(readFileSync(path.join(outside, 'secret.txt'), 'utf8')).toBe('untouched')
    expect(lstatSync(path.join(shared, 'link.ts')).isSymbolicLink()).toBe(false)
    // Links are not carried into the rebuilt folder at all.
    expect(lstatSync(path.join(shared, 'dirlink'), { throwIfNoEntry: false })).toBeUndefined()

    // Each of these goes against a freshly planted hostile tree. A path through a plain file is a 409 ...
    plantHostileShared()
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'file/x.ts', data: 'pwn' }]))).rejects.toMatchObject({ status: 409 })
    // ... so is a path through the directory symlink, and nothing reaches the link target ...
    plantHostileShared()
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'dirlink/x.ts', data: 'pwn' }]))).rejects.toMatchObject({ status: 409 })
    expect(existsSync(path.join(outside, 'x.ts'))).toBe(false)
    // ... and a file cannot replace a symlinked directory, nor a real one.
    plantHostileShared()
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'dirlink', data: 'pwn' }]))).rejects.toMatchObject({ status: 409 })
    mkdirSync(path.join(shared, 'realdir'))
    await expect(deploySharedArchive('p-1', buildTgz([{ path: 'realdir', data: 'pwn' }]))).rejects.toMatchObject({ status: 409 })
    // A refused upload changes nothing: the hostile tree is still exactly as planted.
    expect(lstatSync(path.join(shared, 'dirlink')).isSymbolicLink()).toBe(true)
    expect(readdirSync(outside)).toEqual(['secret.txt'])
  })

  it('a failed merge leaves _shared exactly as it was', async () => {
    await deploySharedArchive('p-1', buildTgz([{ path: 'cors.ts', data: CORS }, { path: 'dir/x.ts', data: 'x' }]))
    const before = footprint('p-1')
    await expect(
      deploySharedArchive('p-1', buildTgz([{ path: 'new.ts', data: 'new' }, { path: 'dir', data: 'now a file' }]))
    ).rejects.toMatchObject({ status: 409 })
    expect(footprint('p-1')).toEqual(before)
  })
})

describe('failures halfway', () => {
  it('writes a tree the runtime user can read even under a restrictive umask', async () => {
    const old = process.umask(0o077)
    try {
      await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'x' }, { path: 'lib/a.ts', data: 'a' }]))
      await deploySharedArchive('p-1', buildTgz([{ path: 'deep/er/b.ts', data: 'b' }]))
    } finally {
      process.umask(old)
    }
    const modes = (p: string) => (lstatSync(p).mode & 0o777).toString(8)
    const root = functionsDir('p-1')
    expect(modes(path.join(root, 'hello'))).toBe('755')
    expect(modes(path.join(root, 'hello', 'lib'))).toBe('755')
    expect(modes(path.join(root, 'hello', 'lib', 'a.ts'))).toBe('644')
    expect(modes(path.join(root, '_shared', 'deep', 'er'))).toBe('755')
    expect(modes(path.join(root, '_shared', 'deep', 'er', 'b.ts'))).toBe('644')
  })

  it('a rename that fails after the old folder was moved away puts the old version back', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v1' }]))
    const real = fsp.rename.bind(fsp)
    let calls = 0
    vi.spyOn(fsp, 'rename').mockImplementation(async (from, to) => {
      calls++
      // 1st rename moves the old folder aside; the 2nd moves the new one in: fail that one.
      if (calls === 2) throw Object.assign(new Error('EIO: simulated'), { code: 'EIO' })
      return real(from, to)
    })
    await expect(deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v2' }]))).rejects.toThrow(/EIO/)
    vi.restoreAllMocks()
    expect(readFileSync(path.join(functionsDir('p-1'), 'hello', 'index.ts'), 'utf8')).toBe('v1')
    expect(footprint('p-1')).toEqual(['functions/', 'functions/hello/', 'functions/hello/index.ts'])
  })

  it('a full disk while writing leaves the old version and no staging folder', async () => {
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v1' }]))
    const real = fsp.writeFile.bind(fsp)
    let writes = 0
    vi.spyOn(fsp, 'writeFile').mockImplementation(async (file, data, options) => {
      if (++writes === 2) throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
      return real(file, data, options)
    })
    await expect(
      deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'v2' }, { path: 'b.ts', data: 'b' }, { path: 'c.ts', data: 'c' }]))
    ).rejects.toThrow(/ENOSPC/)
    vi.restoreAllMocks()
    expect(readFileSync(path.join(functionsDir('p-1'), 'hello', 'index.ts'), 'utf8')).toBe('v1')
    expect(footprint('p-1')).toEqual(['functions/', 'functions/hello/', 'functions/hello/index.ts'])
  })

  it('removes staging folders that an earlier crash left behind, and only old ones', async () => {
    const volumes = path.dirname(functionsDir('p-1'))
    const stale = path.join(volumes, '.fn-staging-crashed')
    const fresh = path.join(volumes, '.fn-staging-in-flight')
    const unrelated = path.join(volumes, 'logs')
    for (const d of [stale, fresh, unrelated]) mkdirSync(d, { recursive: true })
    const old = new Date(Date.now() - 3 * 3600 * 1000)
    await fsp.utimes(stale, old, old)
    await deployFunctionArchive('p-1', 'hello', buildTgz([{ path: 'index.ts', data: 'x' }]))
    expect(existsSync(stale)).toBe(false)
    expect(existsSync(fresh)).toBe(true)
    expect(existsSync(unrelated)).toBe(true)
  })
})

describe('concurrency', () => {
  it('simultaneous deploys of one function never leave a mix of two uploads', async () => {
    const uploads = Array.from({ length: 12 }, (_, i) =>
      buildTgz([
        { path: 'index.ts', data: `v${i}` },
        { path: `only-${i}.ts`, data: `v${i}` },
        { path: 'lib/shared.ts', data: `v${i}` },
      ])
    )
    await Promise.all(uploads.map((tgz) => deployFunctionArchive('p-1', 'hello', tgz)))
    const dir = path.join(functionsDir('p-1'), 'hello')
    const version = readFileSync(path.join(dir, 'index.ts'), 'utf8')
    const n = version.slice(1)
    expect(await listFunctionFiles('p-1', 'hello')).toEqual(['index.ts', 'lib/shared.ts', `only-${n}.ts`])
    expect(readFileSync(path.join(dir, 'lib', 'shared.ts'), 'utf8')).toBe(version)
    expect(footprint('p-1').filter((p) => p.includes('staging'))).toEqual([])
  })

  it('deploys of different projects do not wait for each other', async () => {
    const order: string[] = []
    const real = fsp.rename.bind(fsp)
    vi.spyOn(fsp, 'rename').mockImplementation(async (from, to) => {
      if (String(to).includes('/p-slow/')) await new Promise((r) => setTimeout(r, 150))
      order.push(String(to).includes('/p-slow/') ? 'slow' : 'fast')
      return real(from, to)
    })
    const tgz = buildTgz([{ path: 'index.ts', data: 'x' }])
    await Promise.all([deployFunctionArchive('p-slow', 'a', tgz), deployFunctionArchive('p-fast', 'a', tgz)])
    expect(order[0]).toBe('fast')
  })
})
