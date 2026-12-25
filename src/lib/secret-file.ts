import { randomBytes } from 'node:crypto'
import fs from 'node:fs/promises'
import path from 'node:path'

/**
 * Write a file that holds credentials (a project's `.env`, `.env.functions`).
 *
 * `writeFile`'s `mode` only applies when the file is created, so a file written once with the
 * default umask stays world-readable forever. Setting the mode again after every write is what
 * tightens the files that already exist, the next time the panel touches them.
 */
export const SECRET_FILE_MODE = 0o600

/**
 * Replace a file all at once: the new content goes to a temp file in the same directory (mode set
 * from its first byte, flushed to disk), which is then renamed over the target. `fs.writeFile`
 * truncates the target and writes in place, so a full disk or a crash part-way leaves a cut-off
 * file (for a `.env`, without its tail secrets). With this, the target is either the old file or
 * the new one. A failed write removes the temp file and leaves the target untouched.
 *
 * Without an explicit `mode` the target keeps the mode (and the owner, where the process may set
 * it) of the file it replaces; a new file gets 0644.
 */
export async function writeFileAtomic(target: string, content: string, mode?: number): Promise<void> {
  // A symlinked target is written through, not replaced by a regular file.
  const filePath = await fs.realpath(target).catch(() => target)
  const existing = await fs.stat(filePath).catch(() => null)
  const fileMode = mode ?? (existing ? existing.mode & 0o777 : 0o644)
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${randomBytes(6).toString('hex')}.tmp`)
  try {
    await fs.writeFile(tmp, content, { mode: fileMode, flag: 'wx' })
    await fs.chmod(tmp, fileMode)
    const handle = await fs.open(tmp, 'r+')
    try {
      await handle.sync()
    } finally {
      await handle.close()
    }
    if (existing) await fs.chown(tmp, existing.uid, existing.gid).catch(() => undefined)
    await fs.rename(tmp, filePath)
  } catch (err) {
    await fs.rm(tmp, { force: true }).catch(() => undefined)
    throw err
  }
}

export async function writeSecretFile(filePath: string, content: string): Promise<void> {
  await writeFileAtomic(filePath, content, SECRET_FILE_MODE)
}
