import { promisify } from 'node:util'
import { gunzip } from 'node:zlib'

/**
 * A strict, dependency-free reader for `.tar.gz` uploads (ADR-0004).
 *
 * An archive is a trust boundary: whoever can deploy a function chooses every path and byte in it.
 * So the reader accepts only what a source folder needs (regular files and directories, UTF-8 paths
 * inside the archive root) and refuses everything else by name instead of "doing its best":
 * symlinks, hard links, devices, absolute or `..` paths, control characters, duplicates and
 * case-colliding paths, and anything beyond the size, count and depth limits. Nothing is written
 * here; callers get validated `{ path, data }` pairs and decide where they go.
 */

const gunzipAsync = promisify(gunzip)

export class TarError extends Error {
  constructor(
    message: string,
    readonly status = 400
  ) {
    super(message)
    this.name = 'TarError'
  }
}

export interface TarLimits {
  /** Total bytes of file content. */
  maxBytes: number
  maxFiles: number
  /** Deepest allowed path, in segments (`a/b/c.ts` is 3). */
  maxDepth: number
}

export interface TarFile {
  /** Normalised, relative, `/`-separated, no leading `./`. */
  path: string
  data: Buffer
}

const BLOCK = 512
/** A pax or GNU long-name record is a path; 64 KiB is far more than any legitimate one. */
const MAX_META_BYTES = 64 * 1024
const MAX_SEGMENT_BYTES = 255
const MAX_PATH_BYTES = 1024

/** Show a hostile string in an error message without letting it forge log lines. */
function show(value: string): string {
  const cut = value.length > 100 ? `${value.slice(0, 100)}…` : value
  return JSON.stringify(cut)
}

function formatBytes(n: number): string {
  if (n >= 1024 * 1024) return `${+(n / 1024 / 1024).toFixed(2)} MiB`
  if (n >= 1024) return `${+(n / 1024).toFixed(1)} KiB`
  return `${n} B`
}

/**
 * Upper bound for a legitimate archive, compressed or not: the content limit plus tar's own
 * overhead (header, padding, a long-name record) for every entry the count limits allow.
 */
export function archiveByteCap(limits: TarLimits): number {
  return limits.maxBytes + (2 * limits.maxFiles + 2) * 3072 + 1024
}

/**
 * Validate and normalise one entry path. Returns '' for the archive root (`./`).
 * Throws {@link TarError} for anything that could leave the extraction folder or confuse a
 * filesystem: absolute paths, `..`, backslashes, drive letters, NUL and other control characters,
 * empty or `.` segments in the middle, over-long names.
 */
export function normalizeEntryPath(raw: string): string {
  let p = raw
  if (/[\u0000-\u001f\u007f\\]/.test(p)) throw new TarError(`Unsafe path ${show(p)}: control character or backslash`)
  if (p.startsWith('/')) throw new TarError(`Unsafe path ${show(p)}: absolute paths are not allowed`)
  if (/^[A-Za-z]:/.test(p)) throw new TarError(`Unsafe path ${show(p)}: drive letters are not allowed`)
  while (p.startsWith('./')) p = p.slice(2)
  if (p === '.' || p === '') return ''
  if (p.endsWith('/')) p = p.slice(0, -1)
  const segments = p.split('/')
  for (const segment of segments) {
    if (segment === '..') throw new TarError(`Unsafe path ${show(raw)}: ".." is not allowed`)
    if (segment === '' || segment === '.') throw new TarError(`Unsafe path ${show(raw)}: empty or "." segment`)
    if (Buffer.byteLength(segment) > MAX_SEGMENT_BYTES) throw new TarError(`Path ${show(raw)} has a name over 255 bytes`)
  }
  if (Buffer.byteLength(p) > MAX_PATH_BYTES) throw new TarError(`Path ${show(raw)} is over ${MAX_PATH_BYTES} bytes`)
  return segments.join('/')
}

function cString(buf: Buffer): Buffer {
  const nul = buf.indexOf(0)
  return nul === -1 ? buf : buf.subarray(0, nul)
}

function decodeUtf8(buf: Buffer, what: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf)
  } catch {
    throw new TarError(`Archive ${what} is not valid UTF-8`)
  }
}

function parseOctal(field: Buffer, what: string): number {
  if (field[0] & 0x80) throw new TarError(`Archive ${what} uses an unsupported (base-256) encoding`)
  const text = cString(field).toString('latin1').trim()
  if (text === '') return 0
  if (!/^[0-7]+$/.test(text)) throw new TarError(`Archive ${what} is not a number: the file is not a valid tar`)
  return parseInt(text, 8)
}

/** Parse pax records (`<len> <key>=<value>\n`); only `path` is honoured, `size` is refused. */
function parsePax(data: Buffer): { path?: string } {
  const out: { path?: string } = {}
  let i = 0
  while (i < data.length) {
    const space = data.indexOf(0x20, i)
    const lenText = space === -1 ? '' : data.subarray(i, space).toString('latin1')
    if (!/^[0-9]{1,7}$/.test(lenText)) throw new TarError('Archive has a malformed pax header')
    const len = Number(lenText)
    if (len < 4 || i + len > data.length || data[i + len - 1] !== 0x0a) throw new TarError('Archive has a malformed pax header')
    const record = data.subarray(space + 1, i + len - 1)
    const eq = record.indexOf(0x3d)
    if (eq === -1) throw new TarError('Archive has a malformed pax header')
    const key = record.subarray(0, eq).toString('latin1')
    if (key === 'path') out.path = decodeUtf8(record.subarray(eq + 1), 'path')
    else if (key === 'size') throw new TarError('Archive uses a pax size override, which is not supported')
    i += len
  }
  return out
}

function isZeroBlock(block: Buffer): boolean {
  for (let i = 0; i < BLOCK; i++) if (block[i] !== 0) return false
  return true
}

function checksumOk(header: Buffer): boolean {
  let sum = 0
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i]
  const stored = cString(header.subarray(148, 156)).toString('latin1').trim()
  return /^[0-7]+$/.test(stored) && parseInt(stored, 8) === sum
}

/** Decompress with a hard output cap, so a gzip bomb costs `cap` bytes of memory at most. */
async function inflate(tgz: Buffer, cap: number): Promise<Buffer> {
  try {
    return await gunzipAsync(tgz, { maxOutputLength: cap })
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ERR_BUFFER_TOO_LARGE' || error instanceof RangeError) {
      throw new TarError(`Archive is larger than ${formatBytes(cap)} once decompressed`, 413)
    }
    throw new TarError('The upload is not a valid .tar.gz (gzip stream is corrupt or truncated)')
  }
}

export async function readTarGz(tgz: Buffer, limits: TarLimits): Promise<TarFile[]> {
  const tar = await inflate(tgz, archiveByteCap(limits))

  const files: TarFile[] = []
  /** lower-cased NFC path -> the spelling first seen, and whether it is a directory. */
  const seen = new Map<string, { spelling: string; dir: boolean }>()
  let totalBytes = 0
  let dirCount = 0
  let pendingPath: string | undefined

  const claim = (p: string, dir: boolean, explicit: boolean) => {
    const key = p.normalize('NFC').toLowerCase()
    const prior = seen.get(key)
    if (!prior) {
      seen.set(key, { spelling: p, dir })
      if (dir && ++dirCount > limits.maxFiles) throw new TarError(`Archive has more than ${limits.maxFiles} directories`, 413)
      return
    }
    if (prior.spelling !== p) throw new TarError(`Duplicate path (names differ only by case or Unicode form): ${show(p)}`)
    if (prior.dir !== dir) throw new TarError(`${show(p)} is both a file and a directory in the archive`)
    if (!dir) throw new TarError(`Duplicate path ${show(p)} in the archive`)
    void explicit
  }

  let offset = 0
  while (offset < tar.length) {
    if (offset + BLOCK > tar.length) throw new TarError('Archive is truncated (partial tar block)')
    const header = tar.subarray(offset, offset + BLOCK)
    if (isZeroBlock(header)) break
    if (!checksumOk(header)) throw new TarError('Archive has a bad header checksum: the file is not a valid tar')
    offset += BLOCK

    const type = String.fromCharCode(header[156] || 0x30)
    const size = parseOctal(header.subarray(124, 136), 'entry size')
    const isMeta = type === 'x' || type === 'g' || type === 'L' || type === 'K'
    if (isMeta ? size > MAX_META_BYTES : size > limits.maxBytes - totalBytes) {
      throw isMeta
        ? new TarError('Archive has an oversized extended header')
        : new TarError(`Archive content is larger than ${formatBytes(limits.maxBytes)}`, 413)
    }
    const padded = Math.ceil(size / BLOCK) * BLOCK
    if (offset + size > tar.length) throw new TarError('Archive is truncated (entry data is cut off)')
    const data = tar.subarray(offset, offset + size)
    offset += Math.min(padded, tar.length - offset)

    if (type === 'x') {
      const pax = parsePax(data)
      if (pax.path !== undefined) pendingPath = pax.path
      continue
    }
    if (type === 'L') {
      pendingPath = decodeUtf8(cString(data), 'long name')
      continue
    }
    if (type === 'g' || type === 'K') continue // global pax / long link name: nothing we use

    let name = decodeUtf8(cString(header.subarray(0, 100)), 'path')
    const magic = header.subarray(257, 263).toString('latin1')
    if (magic === 'ustar\0') {
      const prefix = decodeUtf8(cString(header.subarray(345, 500)), 'path prefix')
      if (prefix) name = `${prefix}/${name}`
    }
    if (pendingPath !== undefined) {
      name = pendingPath
      pendingPath = undefined
    }

    if (type !== '0' && type !== '5') {
      throw new TarError(`Entry ${show(name)} has unsupported type "${type}": only files and directories are allowed`)
    }
    if (type === '0' && name.endsWith('/')) {
      throw new TarError(`Entry ${show(name)} is a file whose name ends in "/"`)
    }
    const rel = normalizeEntryPath(name)
    if (rel !== '' && rel.split('/').length > limits.maxDepth) {
      throw new TarError(`Path ${show(rel)} is deeper than ${limits.maxDepth} levels`)
    }

    if (rel === '') {
      if (type === '0') throw new TarError(`Entry ${show(name)} is a file with no name`)
      continue
    }
    const parts = rel.split('/')
    for (let i = 1; i < parts.length; i++) claim(parts.slice(0, i).join('/'), true, false)
    if (type === '5') {
      claim(rel, true, true)
      continue
    }
    if (files.length >= limits.maxFiles) throw new TarError(`Archive has more than ${limits.maxFiles} files`, 413)
    claim(rel, false, true)
    totalBytes += size
    files.push({ path: rel, data: Buffer.from(data) })
  }
  if (pendingPath !== undefined) throw new TarError('Archive ends after an extended header with no entry')
  return files
}
