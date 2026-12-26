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
 * Whole-segment containment: `candidate` is `root` itself or below it. It compares path segments and
 * never a string prefix, so `/a/..extra` is inside `/a` and `/ab` is not.
 */
export function isInsideDir(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate)
  if (rel === '') return true
  return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel)
}

/** Like isInsideDir, but `candidate` must be below `root`, not `root` itself. */
export function isStrictlyInsideDir(root: string, candidate: string): boolean {
  return path.relative(root, candidate) !== '' && isInsideDir(root, candidate)
}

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
  // A symlinked target is written through, not replaced by a regular file. A link that cannot be
  // resolved (dangling, looping) is never replaced: it throws instead of falling back to the lexical path.
  const filePath = await realpathOrAbsent(target)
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

/** A project file that is a link which does not resolve, or whose real path leaves the project dir. */
export class UnresolvedProjectFileError extends Error {
  constructor(file: string, reason: string) {
    super(`${path.basename(file)}: ${reason}`)
    this.name = 'UnresolvedProjectFileError'
  }
}

async function lstatOrNull(file: string) {
  try {
    return await fs.lstat(file)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** The real path of `target`, or `target` itself when nothing (not even a link) is there. */
async function realpathOrAbsent(target: string): Promise<string> {
  try {
    return await fs.realpath(target)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ELOOP') throw new UnresolvedProjectFileError(target, 'is a link that loops')
    if (code !== 'ENOENT') throw err
    // realpath also reports ENOENT for a dangling link (leaf or intermediate dir): only an absent leaf is absent.
    if (await lstatOrNull(target)) throw new UnresolvedProjectFileError(target, 'is a link that does not resolve')
    return target
  }
}

/**
 * Resolve a file of a project's docker dir to the path that is really read and written.
 * Returns null when the file is absent. Throws UnresolvedProjectFileError for a dangling or looping
 * link, and for a link whose real path is outside the real path of the dir (another project's files).
 * The lexical and the resolved form are both used: a dir that is itself a link is fine.
 */
export async function resolveProjectFile(file: string): Promise<string | null> {
  const root = await assertProjectRoots(path.dirname(file), file)
  let real: string
  try {
    real = await fs.realpath(file)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ELOOP') throw new UnresolvedProjectFileError(file, 'is a link that loops')
    if (code !== 'ENOENT') throw err
    if (!(await lstatOrNull(file))) return null
    throw new UnresolvedProjectFileError(file, 'is a link that does not resolve')
  }
  if (!isInsideDir(root, real)) {
    throw new UnresolvedProjectFileError(file, 'resolves outside the project directory')
  }
  return real
}

/**
 * The project's roots, judged in lexical AND resolved form: the docker dir `<base>/<slug>/docker`.
 * Its realpath must lie inside the realpath of the slug dir (a docker dir linked to another tenant, or
 * up to the projects root, leaves it). If the slug dir resolves inside the realpath of the projects
 * base, it must be exactly `<realbase>/<slug>` (a slug dir linked to another tenant's dir is not
 * this project); a slug dir linked to another disk outside the base is allowed.
 * Returns the realpath of the docker dir.
 */
async function assertProjectRoots(dockerDir: string, file: string): Promise<string> {
  const realDocker = await fs.realpath(dockerDir)
  const slugDir = path.dirname(dockerDir)
  const realSlug = await fs.realpath(slugDir)
  if (!isStrictlyInsideDir(realSlug, realDocker)) {
    throw new UnresolvedProjectFileError(file, 'the project docker directory resolves outside the project directory')
  }
  const realBase = await fs.realpath(path.dirname(slugDir))
  // The slug dir may not be the projects root or one of its ancestors (`acme -> .`, `acme -> ../..`).
  if (isInsideDir(realSlug, realBase)) {
    throw new UnresolvedProjectFileError(file, 'the project directory resolves to the projects root or above')
  }
  if (isStrictlyInsideDir(realBase, realSlug) && realSlug !== path.join(realBase, path.basename(slugDir))) {
    throw new UnresolvedProjectFileError(file, 'the project directory resolves to another project directory')
  }
  return realDocker
}

/**
 * A project's two managed files must be two files: a `.env` linked to the compose file (or the other
 * way round, or a hard link) would get env lines merged into YAML, or compose text over the secrets.
 */
export async function assertDistinctProjectFiles(a: string, b: string): Promise<void> {
  const [sa, sb] = await Promise.all([fs.stat(a).catch(() => null), fs.stat(b).catch(() => null)])
  if (sa && sb && sa.dev === sb.dev && sa.ino === sb.ino) {
    throw new UnresolvedProjectFileError(a, `and ${path.basename(b)} are the same file`)
  }
}

export async function writeSecretFile(filePath: string, content: string): Promise<void> {
  await writeFileAtomic(filePath, content, SECRET_FILE_MODE)
}
