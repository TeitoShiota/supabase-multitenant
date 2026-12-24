import { gzipSync } from 'node:zlib'

/**
 * Minimal tar writer for tests. It writes whatever it is told, including entries a sane tool
 * would refuse to produce (`../x`, absolute paths, symlinks), so the reader can be attacked.
 */
export interface TarEntry {
  path: string
  /** '0' file, '5' dir, '2' symlink, '1' hard link, '3' char device, '6' fifo, 'x'/'L'/... raw. */
  type?: string
  data?: string | Buffer
  linkname?: string
  /** Override the size field (to lie about it). */
  sizeField?: number
  /** ustar prefix field (joined to `path` with a slash by readers). */
  prefix?: string
}

function octal(value: number, width: number): string {
  return value.toString(8).padStart(width - 1, '0') + '\0'
}

function header(entry: TarEntry, size: number): Buffer {
  const h = Buffer.alloc(512)
  const name = Buffer.from(entry.path, 'utf8')
  name.copy(h, 0, 0, Math.min(100, name.length))
  h.write(octal(0o644, 8), 100, 'latin1')
  h.write(octal(0, 8), 108, 'latin1')
  h.write(octal(0, 8), 116, 'latin1')
  h.write(octal(entry.sizeField ?? size, 12), 124, 'latin1')
  h.write(octal(0, 12), 136, 'latin1')
  h.write('        ', 148, 'latin1')
  h.write(entry.type ?? '0', 156, 'latin1')
  if (entry.linkname) h.write(entry.linkname, 157, 'latin1')
  h.write('ustar\0', 257, 'latin1')
  h.write('00', 263, 'latin1')
  if (entry.prefix) Buffer.from(entry.prefix, 'utf8').copy(h, 345, 0, 155)
  let sum = 0
  for (const byte of h) sum += byte
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1')
  return h
}

export function buildTar(entries: TarEntry[], opts: { terminate?: boolean } = {}): Buffer {
  const parts: Buffer[] = []
  for (const entry of entries) {
    const data = entry.data === undefined ? Buffer.alloc(0) : Buffer.from(entry.data)
    parts.push(header(entry, data.length))
    if (data.length) {
      parts.push(data)
      const pad = (512 - (data.length % 512)) % 512
      if (pad) parts.push(Buffer.alloc(pad))
    }
  }
  if (opts.terminate !== false) parts.push(Buffer.alloc(1024))
  return Buffer.concat(parts)
}

export function buildTgz(entries: TarEntry[], opts: { terminate?: boolean } = {}): Buffer {
  return gzipSync(buildTar(entries, opts))
}

/** A pax extended header record: `<len> <key>=<value>\n`, length includes itself. */
export function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`
  let len = Buffer.byteLength(body) + 1
  while (String(len).length + Buffer.byteLength(body) !== len) len = String(len).length + Buffer.byteLength(body)
  return `${len}${body}`
}
