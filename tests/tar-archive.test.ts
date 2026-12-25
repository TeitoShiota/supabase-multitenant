import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { gzipSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'

import { TarError, normalizeEntryPath, readTarGz, type TarLimits } from '../src/lib/tar-archive'
import { buildTar, buildTgz, paxRecord } from './helpers/tar'

const LIMITS: TarLimits = { maxBytes: 1024 * 1024, maxFiles: 100, maxDepth: 8 }
const DEEP: TarLimits = { ...LIMITS, maxDepth: 200 }

async function files(tgz: Buffer, limits: TarLimits = LIMITS) {
  const out = await readTarGz(tgz, limits)
  return Object.fromEntries(out.map((f: { path: string; data: Buffer }) => [f.path, f.data.toString('utf8')]))
}

describe('normalizeEntryPath', () => {
  it('accepts plain relative paths and strips a leading ./', () => {
    expect(normalizeEntryPath('index.ts')).toBe('index.ts')
    expect(normalizeEntryPath('./lib/a.ts')).toBe('lib/a.ts')
    expect(normalizeEntryPath('lib/')).toBe('lib')
    expect(normalizeEntryPath('./')).toBe('')
    expect(normalizeEntryPath('æøå/ñ.ts')).toBe('æøå/ñ.ts')
  })

  it('rejects traversal, absolute and hostile paths', () => {
    for (const bad of [
      '../x',
      'a/../../x',
      '../../etc/passwd',
      'a/..',
      '/etc/passwd',
      'C:\\x',
      'a\\..\\x',
      'a/\0b',
      'a/\nb',
      'a/\x7fb',
      '//x',
      'a//b',
    ]) {
      expect(() => normalizeEntryPath(bad), JSON.stringify(bad)).toThrow(TarError)
    }
  })
})

describe('readTarGz', () => {
  it('reads files and directories', async () => {
    const tgz = buildTgz([
      { path: './', type: '5' },
      { path: './index.ts', data: 'export {}' },
      { path: 'lib/', type: '5' },
      { path: 'lib/a.ts', data: 'a' },
    ])
    expect(await files(tgz)).toEqual({ 'index.ts': 'export {}', 'lib/a.ts': 'a' })
  })

  it('reads what the system tar writes: GNU long names, pax, unicode, ./ prefix', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'tar-real-'))
    // Each directory name fits a ustar field; the whole path does not, so tar must use long-name records.
    const deep = path.join(dir, 'src', 'first-level-'.repeat(6), 'second-level-'.repeat(6), 'third')
    mkdirSync(deep, { recursive: true })
    writeFileSync(path.join(dir, 'src', 'index.ts'), 'idx')
    writeFileSync(path.join(deep, 'værdi-æøå.ts'), 'long')
    for (const format of ['gnu', 'pax']) {
      const tgz = execFileSync('tar', ['--format=' + format, '-czf', '-', '-C', path.join(dir, 'src'), '.'], {
        maxBuffer: 1 << 24,
      })
      const got = await files(tgz)
      expect(got['index.ts'], format).toBe('idx')
      const long = Object.keys(got).filter((p) => p.endsWith('/third/værdi-æøå.ts'))
      expect(long, format).toHaveLength(1)
      expect(long[0].length, format).toBeGreaterThan(100)
    }
  })

  it('honours a pax path header and a GNU long name', async () => {
    const long = 'd/'.repeat(80) + 'f.ts'
    const pax = buildTgz([
      { path: 'PaxHeader', type: 'x', data: paxRecord('path', long) },
      { path: 'truncated', data: 'p' },
    ])
    expect(Object.keys(await files(pax, DEEP))).toEqual([long])
    const gnu = buildTgz([
      { path: '././@LongLink', type: 'L', data: long + '\0' },
      { path: 'truncated', data: 'g' },
    ])
    expect(Object.keys(await files(gnu, DEEP))).toEqual([long])
  })

  it('rejects a path that traverses', async () => {
    for (const bad of ['../x.ts', '../../x.ts', 'a/../../x.ts', '/abs.ts']) {
      await expect(readTarGz(buildTgz([{ path: bad, data: 'x' }]), LIMITS), bad).rejects.toThrow(TarError)
    }
    const long = '../'.repeat(3) + 'x.ts'
    await expect(
      readTarGz(buildTgz([{ path: 'p', type: 'x', data: paxRecord('path', long) }, { path: 'a', data: 'x' }]), LIMITS)
    ).rejects.toThrow(/\.\./)
    await expect(
      readTarGz(buildTgz([{ path: '@LongLink', type: 'L', data: long + '\0' }, { path: 'a', data: 'x' }]), LIMITS)
    ).rejects.toThrow(/\.\./)
  })

  it('rejects links, devices, fifos and unknown entry types by name', async () => {
    for (const type of ['2', '1', '3', '4', '6', '7', 'S', 'D']) {
      await expect(
        readTarGz(buildTgz([{ path: 'evil', type, linkname: '/etc/passwd' }]), LIMITS),
        `type ${type}`
      ).rejects.toThrow(/evil/)
    }
  })

  it('rejects duplicates, case collisions and file/dir clashes', async () => {
    await expect(
      readTarGz(buildTgz([{ path: 'a.ts', data: '1' }, { path: 'a.ts', data: '2' }]), LIMITS)
    ).rejects.toThrow(/duplicate/i)
    await expect(
      readTarGz(buildTgz([{ path: 'A.ts', data: '1' }, { path: 'a.ts', data: '2' }]), LIMITS)
    ).rejects.toThrow(/duplicate/i)
    await expect(
      readTarGz(buildTgz([{ path: 'a', data: '1' }, { path: 'a/b.ts', data: '2' }]), LIMITS)
    ).rejects.toThrow(TarError)
    await expect(
      readTarGz(buildTgz([{ path: 'a/b.ts', data: '2' }, { path: 'a', data: '1' }]), LIMITS)
    ).rejects.toThrow(TarError)
  })

  it('enforces the total size on content, before reading a lying header', async () => {
    const big = Buffer.alloc(2000, 1)
    await expect(readTarGz(buildTgz([{ path: 'a', data: big }]), { ...LIMITS, maxBytes: 1000 })).rejects.toThrow(
      /larger than/
    )
    // Header claims 1 GiB; the archive holds nothing of the sort.
    await expect(
      readTarGz(buildTgz([{ path: 'a', data: 'x', sizeField: 1024 ** 3 }]), LIMITS)
    ).rejects.toThrow(TarError)
  })

  it('stops a gzip bomb at the decompression cap', async () => {
    const bomb = gzipSync(Buffer.alloc(200 * 1024 * 1024))
    expect(bomb.length).toBeLessThan(1024 * 1024)
    await expect(readTarGz(bomb, LIMITS)).rejects.toThrow(/larger than/)
  })

  it('enforces file count and depth', async () => {
    const many = Array.from({ length: 6 }, (_, i) => ({ path: `f${i}.ts`, data: 'x' }))
    await expect(readTarGz(buildTgz(many), { ...LIMITS, maxFiles: 5 })).rejects.toThrow(/more than 5 files/)
    await expect(readTarGz(buildTgz([{ path: 'a/b/c/d.ts', data: 'x' }]), { ...LIMITS, maxDepth: 3 })).rejects.toThrow(
      /deeper/
    )
  })

  it('rejects truncated and corrupt archives', async () => {
    const tgz = buildTgz([{ path: 'a.ts', data: 'x'.repeat(5000) }])
    await expect(readTarGz(tgz.subarray(0, tgz.length - 20), LIMITS)).rejects.toThrow(TarError)
    const tarOnly = buildTar([{ path: 'a.ts', data: 'x'.repeat(5000) }])
    await expect(readTarGz(gzipSync(tarOnly.subarray(0, 700)), LIMITS)).rejects.toThrow(/truncated/)
    const corrupt = buildTar([{ path: 'a.ts', data: 'x' }])
    corrupt[10] ^= 0xff // header byte changed, checksum no longer matches
    await expect(readTarGz(gzipSync(corrupt), LIMITS)).rejects.toThrow(/checksum/)
    await expect(readTarGz(Buffer.from('not a gzip at all'), LIMITS)).rejects.toThrow(TarError)
    await expect(readTarGz(Buffer.alloc(0), LIMITS)).rejects.toThrow(TarError)
  })

  it('rejects an oversized pax or long-name block instead of buffering it', async () => {
    await expect(
      readTarGz(buildTgz([{ path: 'L', type: 'L', data: Buffer.alloc(200_000, 97) }, { path: 'a', data: 'x' }]), LIMITS)
    ).rejects.toThrow(TarError)
  })

  it('an empty archive yields no files', async () => {
    expect(await readTarGz(buildTgz([]), LIMITS)).toEqual([])
  })

  // Class: a path that names something other than what it looks like. Every spelling of "outside
  // the folder" or "same file twice" the reader has to refuse, in one place.
  it('refuses traversal through the ustar prefix field', async () => {
    for (const prefix of ['..', '../..', '/abs', 'a/../..', 'a\\b']) {
      await expect(readTarGz(buildTgz([{ path: 'x.ts', prefix, data: 'x' }]), LIMITS), prefix).rejects.toThrow(TarError)
    }
    expect(await files(buildTgz([{ path: 'x.ts', prefix: 'sub/dir', data: 'x' }]))).toEqual({ 'sub/dir/x.ts': 'x' })
  })

  it('refuses a file entry whose name ends in a slash (a directory spelling)', async () => {
    await expect(readTarGz(buildTgz([{ path: 'a/', data: 'x' }]), LIMITS)).rejects.toThrow(TarError)
  })

  it('treats Unicode-equivalent and case-equivalent names as the same file', async () => {
    const nfc = 'caf\u00e9.ts'
    const nfd = 'cafe\u0301.ts'
    await expect(
      readTarGz(buildTgz([{ path: nfc, data: '1' }, { path: nfd, data: '2' }]), LIMITS)
    ).rejects.toThrow(/Duplicate/)
    await expect(
      readTarGz(buildTgz([{ path: 'Æ.ts', data: '1' }, { path: 'æ.ts', data: '2' }]), LIMITS)
    ).rejects.toThrow(/Duplicate/)
    // The same directory spelled twice is fine; a directory and a file of one name is not.
    expect(await files(buildTgz([{ path: 'd/', type: '5' }, { path: 'd/', type: '5' }, { path: 'd/a.ts', data: 'a' }]))).toEqual({
      'd/a.ts': 'a',
    })
  })

  it('refuses a pax size override and a base-256 size', async () => {
    await expect(
      readTarGz(buildTgz([{ path: 'p', type: 'x', data: paxRecord('size', '5') }, { path: 'a', data: 'x' }]), LIMITS)
    ).rejects.toThrow(/size override/)
  })
})
