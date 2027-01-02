import fs from 'node:fs/promises'
import path from 'node:path'

import { withKeyedLock } from './keyed-lock'
import { resolveProjectFile, writeSecretFile } from './secret-file'

/**
 * Edit individual variables in a `.env` file, leaving everything else alone.
 *
 * The panel's existing writer (`updateProjectEnvVars`) writes the file from only the variables it is
 * handed, so adding one setting through it deletes the project's ports, database password and JWT
 * secret. Any code that touches a `.env` it does not own must preserve the lines it did not name —
 * so that is what this does, and nothing else. A `null` value removes a line, which is different
 * from setting it empty: an empty `OPENAI_BASE_URL` is still a URL as far as the SDK is concerned.
 */
export async function mergeEnvFile(
  envFilePath: string,
  entries: Record<string, string | null>
): Promise<{ before: string | null; after: string }> {
  // Read, merge and rename as one step per file: two overlapping merges would each start from the
  // old content and the last rename would drop the other's change.
  return withKeyedLock(await envFileLockKey(envFilePath), () => mergeEnvFileUnlocked(envFilePath, entries))
}

/**
 * Undo a `mergeEnvFile`. The read, the comparison and the write happen inside the file's queue, so a
 * merge by another writer cannot land between them and be erased.
 *
 * If nobody touched the file since the merge (it is still `merge.after`), put it back byte for byte
 * (or remove it, when there was none). Otherwise put back only `keys`, to what they were in
 * `merge.before`, into the current file. A file that is gone, or cannot be read, is not silently
 * treated as "nothing to undo": a missing file needs nothing, an unreadable one throws.
 */
export async function undoEnvMerge(
  envFilePath: string,
  merge: { before: string | null; after: string },
  keys: string[]
): Promise<void> {
  return withKeyedLock(await envFileLockKey(envFilePath), async () => {
    let current: string | null = null
    const real = await resolveProjectFile(envFilePath)
    if (real !== null) {
      try {
        current = await fs.readFile(real, 'utf8')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      }
    }
    if (current === null) return
    if (current === merge.after) {
      if (merge.before === null) await fs.rm(real as string, { force: true })
      else await writeSecretFile(envFilePath, merge.before)
      return
    }
    const lines = (merge.before ?? '').split('\n')
    const back: Record<string, string | null> = {}
    for (const k of keys) {
      const line = lines.find((l) => l.startsWith(`${k}=`))
      back[k] = line === undefined ? null : line.slice(k.length + 1)
    }
    await mergeEnvFileUnlocked(envFilePath, back)
  })
}

/**
 * The lock key for a file: its directory's real path plus its name, so a path spelled through a
 * link to the same directory queues behind the same writers. A directory that cannot be resolved
 * falls back to the normalised path; the write below refuses it anyway.
 */
async function envFileLockKey(envFilePath: string): Promise<string> {
  const dir = path.dirname(path.resolve(envFilePath))
  const realDir = await fs.realpath(dir).catch(() => dir)
  return `file:${path.join(realDir, path.basename(envFilePath))}`
}

async function mergeEnvFileUnlocked(
  envFilePath: string,
  entries: Record<string, string | null>
): Promise<{ before: string | null; after: string }> {
  // Only a missing file counts as an empty one. Any other read error (EMFILE, EIO, EACCES) must not
  // turn into "there was no .env": the write below would replace the project's secrets with only the
  // lines handed in here.
  // A link that does not resolve, or resolves outside the project dir, is refused, not read as absent.
  let before: string | null = null
  const real = await resolveProjectFile(envFilePath)
  if (real !== null) {
    try {
      before = await fs.readFile(real, 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    }
  }
  const existing = before ?? ''

  const seen = new Set<string>()
  const lines: string[] = []

  for (const line of existing.split('\n')) {
    const match = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(line)
    if (!match || !Object.hasOwn(entries, match[1])) {
      lines.push(line)
      continue
    }
    const key = match[1]
    seen.add(key)
    const value = entries[key]
    if (value === null) continue
    lines.push(`${key}=${value}`)
  }

  for (const [key, value] of Object.entries(entries)) {
    if (seen.has(key) || value === null) continue
    lines.push(`${key}=${value}`)
  }

  const content = lines.join('\n').replace(/\n{3,}/g, '\n\n')
  const after = content.endsWith('\n') ? content : `${content}\n`
  await writeSecretFile(envFilePath, after)
  // What was read and what was written, so an undo can tell its own write from a later one.
  return { before, after }
}
