import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { writeFileAtomic, writeSecretFile } from '../src/lib/secret-file'

let dir = ''
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'atomic-'))
})
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true })
})

describe('writeFileAtomic', () => {
  it('replaces the content and leaves no temp file', async () => {
    const file = path.join(dir, 'docker-compose.yml')
    await fs.writeFile(file, 'old\n')
    await writeFileAtomic(file, 'new\n')
    expect(await fs.readFile(file, 'utf8')).toBe('new\n')
    expect(await fs.readdir(dir)).toEqual(['docker-compose.yml'])
  })

  it('keeps the mode of the file it replaces, and creates new files 0644', async () => {
    const file = path.join(dir, 'a.yml')
    await fs.writeFile(file, 'x')
    await fs.chmod(file, 0o640)
    await writeFileAtomic(file, 'y')
    expect((await fs.stat(file)).mode & 0o777).toBe(0o640)
    const fresh = path.join(dir, 'b.yml')
    await writeFileAtomic(fresh, 'y')
    expect((await fs.stat(fresh)).mode & 0o777).toBe(0o644)
  })

  it('a secret file is 0600 even when it replaces a world-readable one', async () => {
    const file = path.join(dir, '.env')
    await fs.writeFile(file, 'OLD=1\n')
    await fs.chmod(file, 0o644)
    await writeSecretFile(file, 'NEW=1\n')
    expect((await fs.stat(file)).mode & 0o777).toBe(0o600)
  })

  it('writes through a symlink instead of replacing it', async () => {
    const real = path.join(dir, 'real.env')
    const link = path.join(dir, '.env')
    await fs.writeFile(real, 'OLD=1\n')
    await fs.symlink(real, link)
    await writeFileAtomic(link, 'NEW=1\n')
    expect((await fs.lstat(link)).isSymbolicLink()).toBe(true)
    expect(await fs.readFile(real, 'utf8')).toBe('NEW=1\n')
  })

  it('a failed write leaves the target untouched and no temp file behind', async () => {
    const file = path.join(dir, '.env')
    await fs.writeFile(file, 'KEEP=1\n')
    // A directory where the target's parent should be makes the temp write fail.
    await expect(writeFileAtomic(path.join(dir, 'missing', '.env'), 'X=1\n')).rejects.toThrow()
    expect(await fs.readFile(file, 'utf8')).toBe('KEEP=1\n')
    expect(await fs.readdir(dir)).toEqual(['.env'])
  })
})
