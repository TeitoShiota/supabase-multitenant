import { promises as fs } from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  rows: new Map<string, Record<string, unknown>>(),
  target: null as null | { name: string; push: (s: { files: string[] }) => Promise<void> },
  targetError: null as Error | null,
  findManyCalls: [] as unknown[],
}))

vi.mock('@/lib/db', () => ({
  prisma: {
    projectBackup: {
      update: vi.fn(async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = h.rows.get(where.id)
        if (!row) throw new Error('gone')
        Object.assign(row, data)
        return row
      }),
      findMany: vi.fn(async (args: { where: Record<string, unknown>; take?: number }) => {
        h.findManyCalls.push(args)
        const where = args.where
        const prefixes = ((where.OR as { error: { startsWith: string } }[]) ?? []).map((c) => c.error.startsWith)
        const rows = [...h.rows.values()]
          .filter(
            (r) =>
              (where.kind === undefined || r.kind === where.kind) &&
              r.status === where.status &&
              prefixes.some((p) => typeof r.error === 'string' && r.error.startsWith(p))
          )
          .sort((a, b) => Number(a.createdAt) - Number(b.createdAt))
        return rows.slice(0, args.take ?? rows.length).map((r) => ({ ...r, project: { slug: 'acme-1' } }))
      }),
    },
  },
}))

vi.mock('@/lib/backup-target', async () => {
  const actual = await vi.importActual<typeof import('../src/lib/backup-target')>('../src/lib/backup-target')
  return {
    ...actual,
    selectBackupTarget: () => {
      if (h.targetError) throw h.targetError
      return h.target
    },
  }
})

import {
  OFFSITE_ABANDONED,
  OFFSITE_ERROR_PREFIX,
  OFFSITE_PENDING,
  copyBackupOffsite,
  offsiteBackoffMs,
  offsiteState,
  resetOffsiteInFlightForRestart,
  retryOffsiteCopies,
  settleOffsiteCopies,
  startOffsiteCopy,
} from '@/lib/backup-offsite'
import { BackupTargetConfigError } from '@/lib/backup-target'

let dir = ''
const NAME = 'acme-1_database_20261224T130000Z.dump'
let seq = 0

async function addRow(
  error: string | null,
  opts: { files?: boolean; status?: string; kind?: 'database' | 'storage' } = {}
) {
  const id = `r${++seq}`
  const kind = opts.kind ?? 'database'
  const fileName =
    kind === 'storage'
      ? `acme-1_storage_${String(seq).padStart(4, '0')}.tar.gz`
      : `acme-1_database_${String(seq).padStart(4, '0')}.dump`
  const filePath = path.join(dir, fileName)
  if (opts.files !== false) {
    await fs.writeFile(filePath, 'dump')
    if (kind === 'database') {
      await fs.writeFile(`${filePath}.roles.sql`, 'roles')
      await fs.writeFile(`${filePath}.sha256`, 'manifest')
    }
  }
  h.rows.set(id, {
    id, kind, status: opts.status ?? 'completed', error, fileName, filePath, createdAt: seq,
  })
  return id
}
const err = (id: string) => h.rows.get(id)!.error as string | null
const ok = (pushes: string[][] = []) => ({
  name: 'rsync',
  push: async (s: { files: string[] }) => void pushes.push(s.files),
})
const down = () => ({ name: 'rsync', push: async () => Promise.reject(new Error('down: backup-host.internal.example')) })

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'smt-offsite-'))
  h.rows.clear()
  h.target = null
  h.targetError = null
  h.findManyCalls = []
  seq = 0
  resetOffsiteInFlightForRestart()
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
})
afterEach(async () => {
  vi.restoreAllMocks()
  await fs.rm(dir, { recursive: true, force: true })
})

describe('offsiteState', () => {
  it.each([
    [null, 'none'],
    [undefined, 'none'],
    ['', 'none'],
    [OFFSITE_PENDING, 'pending'],
    [`${OFFSITE_ERROR_PREFIX}: see the panel log`, 'failed'],
    [`${OFFSITE_ABANDONED}: the local files are gone`, 'abandoned'],
    ['pg_dump exit 1', 'none'],
  ])('%j is %s', (value, state) => {
    expect(offsiteState(value as string | null)).toBe(state)
  })
})

// State x event. Every cell of the table in the header of src/lib/backup-offsite.ts.
//
//                       copy ok   copy fails   config error   files gone   restart then retry
//   pending                A          B             C              D              E
//   failed                 F          G             H              I              -
//   abandoned              -          -             -              -              J (never picked up)
//   none                   -          -             -              -              K (never picked up)
describe('state x event', () => {
  const cell = async (initial: string | null, expectedAfter: string | null | RegExp, setup: () => void, opts = {}) => {
    const id = await addRow(initial, opts)
    setup()
    await copyBackupOffsite({
      id,
      fileName: h.rows.get(id)!.fileName as string,
      filePath: h.rows.get(id)!.filePath as string,
      slug: 'acme-1',
      sidecars: true,
    })
    if (expectedAfter instanceof RegExp) expect(String(err(id))).toMatch(expectedAfter)
    else expect(err(id)).toBe(expectedAfter)
    return id
  }
  const configError = (): never => {
    throw new BackupTargetConfigError('not a plain file name')
  }

  it('A pending + copy ok -> none', () => cell(OFFSITE_PENDING, null, () => (h.target = ok())))
  it('B pending + copy fails -> failed', () =>
    cell(OFFSITE_PENDING, new RegExp(`^${OFFSITE_ERROR_PREFIX}`), () => (h.target = down())))
  it('C pending + target refuses the names -> abandoned', () =>
    cell(OFFSITE_PENDING, new RegExp(`^${OFFSITE_ABANDONED}`), () => (h.target = { name: 'rsync', push: async () => configError() })))
  it('D pending + files gone -> abandoned, and nothing is pushed', async () => {
    const pushes: string[][] = []
    await cell(OFFSITE_PENDING, new RegExp(`^${OFFSITE_ABANDONED}`), () => (h.target = ok(pushes)), { files: false })
    expect(pushes).toEqual([])
  })
  it('F failed + copy ok -> none', () => cell(`${OFFSITE_ERROR_PREFIX}: x`, null, () => (h.target = ok())))
  it('G failed + copy fails -> failed', () =>
    cell(`${OFFSITE_ERROR_PREFIX}: x`, new RegExp(`^${OFFSITE_ERROR_PREFIX}`), () => (h.target = down())))
  it('H failed + target refuses the names -> abandoned', () =>
    cell(`${OFFSITE_ERROR_PREFIX}: x`, new RegExp(`^${OFFSITE_ABANDONED}`), () => (h.target = { name: 'rsync', push: async () => configError() })))
  it('I failed + files gone -> abandoned', () =>
    cell(`${OFFSITE_ERROR_PREFIX}: x`, new RegExp(`^${OFFSITE_ABANDONED}`), () => (h.target = ok()), { files: false }))

  it('a set missing only its roles file is abandoned, not pushed without it', async () => {
    const pushes: string[][] = []
    h.target = ok(pushes)
    const id = await addRow(OFFSITE_PENDING)
    await fs.rm(`${h.rows.get(id)!.filePath}.roles.sql`)
    await copyBackupOffsite({
      id, fileName: h.rows.get(id)!.fileName as string, filePath: h.rows.get(id)!.filePath as string,
      slug: 'acme-1', sidecars: true,
    })
    expect(pushes).toEqual([])
    expect(String(err(id))).toMatch(new RegExp(`^${OFFSITE_ABANDONED}`))
  })

  it('E restart in the middle: the row is still pending and the next pass copies it', async () => {
    const id = await addRow(OFFSITE_PENDING)
    h.target = ok()
    expect(await retryOffsiteCopies()).toBe(1)
    expect(err(id)).toBeNull()
  })

  it('L a pending storage archive is retried and pushed alone (no roles file or manifest)', async () => {
    const id = await addRow(OFFSITE_PENDING, { kind: 'storage' })
    const pushes: string[][] = []
    h.target = ok(pushes)
    expect(await retryOffsiteCopies()).toBe(1)
    expect(pushes).toEqual([[h.rows.get(id)!.fileName as string]])
    expect(err(id)).toBeNull()
  })

  it('M a failed storage archive backs off like a database dump, and a database row beside it is unaffected', async () => {
    const s = await addRow(`${OFFSITE_ERROR_PREFIX}: see the panel log`, { kind: 'storage' })
    const d = await addRow(OFFSITE_PENDING)
    h.target = down()
    expect(await retryOffsiteCopies(20, 1000)).toBe(0)
    expect(String(err(s))).toMatch(/^off-box copy failed/)
    expect(String(err(d))).toMatch(/^off-box copy failed/)
    const pushes: string[][] = []
    h.target = ok(pushes)
    expect(await retryOffsiteCopies(20, 1000 + 1000)).toBe(0) // both inside their backoff
    expect(await retryOffsiteCopies(20, 1000 + 16 * 60_000)).toBe(2)
    expect(pushes.map((p) => p.length).sort()).toEqual([1, 3])
  })

  it('J an abandoned row is never picked up again', async () => {
    const id = await addRow(`${OFFSITE_ABANDONED}: x`)
    const pushes: string[][] = []
    h.target = ok(pushes)
    expect(await retryOffsiteCopies()).toBe(0)
    expect(pushes).toEqual([])
    expect(err(id)).toMatch(new RegExp(`^${OFFSITE_ABANDONED}`))
  })

  it('K a copied row (error null) and a backup that failed locally are never picked up', async () => {
    await addRow(null)
    await addRow('pg_dump exit 1', { status: 'failed' })
    await addRow(OFFSITE_PENDING, { status: 'running' })
    const pushes: string[][] = []
    h.target = ok(pushes)
    expect(await retryOffsiteCopies()).toBe(0)
    expect(pushes).toEqual([])
  })

  it('a row whose backup row was deleted mid-copy ends quietly', async () => {
    const id = await addRow(OFFSITE_PENDING)
    h.target = {
      name: 'rsync',
      push: async () => {
        h.rows.delete(id)
      },
    }
    await expect(
      copyBackupOffsite({ id, fileName: NAME, filePath: path.join(dir, 'x'), slug: 'acme-1', sidecars: false })
    ).resolves.toBeDefined()
  })
})

describe('in-flight copies', () => {
  it('the same row is never copied twice at once (manual POST + scheduler retry)', async () => {
    const id = await addRow(OFFSITE_PENDING)
    let release: () => void = () => undefined
    let calls = 0
    let started: () => void = () => undefined
    const pushStarted = new Promise<void>((resolve) => (started = resolve))
    h.target = {
      name: 'rsync',
      push: () => {
        calls++
        started()
        return new Promise<void>((resolve) => (release = resolve))
      },
    }
    const row = {
      id, fileName: h.rows.get(id)!.fileName as string, filePath: h.rows.get(id)!.filePath as string,
      slug: 'acme-1', sidecars: true,
    }
    startOffsiteCopy(row, h.target)
    await pushStarted
    expect(await retryOffsiteCopies()).toBe(0) // in flight: left alone
    expect(await copyBackupOffsite(row, h.target)).toBeUndefined()
    expect(calls).toBe(1)
    release()
    await settleOffsiteCopies()
    expect(err(id)).toBeNull()
  })

  it('a copy that throws unexpectedly clears its in-flight mark, so a later pass can retry', async () => {
    const id = await addRow(OFFSITE_PENDING)
    h.target = { name: 'rsync', push: async () => Promise.reject(new Error('boom')) }
    await retryOffsiteCopies()
    h.target = ok()
    // still within backoff for this process: wait it out by passing a later "now"
    expect(await retryOffsiteCopies(20, Date.now() + offsiteBackoffMs(1) + 1)).toBe(1)
    expect(err(id)).toBeNull()
  })
})

describe('retry queue', () => {
  it('permanently failing rows back off instead of starving the rows behind them', async () => {
    // 30 dead rows (target keeps failing for them) ahead of 3 healthy ones.
    const dead: string[] = []
    for (let i = 0; i < 30; i++) dead.push(await addRow(`${OFFSITE_ERROR_PREFIX}: x`))
    const healthy = [await addRow(OFFSITE_PENDING), await addRow(OFFSITE_PENDING), await addRow(OFFSITE_PENDING)]
    const failing = new Set(dead.map((id) => h.rows.get(id)!.fileName as string))
    const pushed: string[] = []
    h.target = {
      name: 'rsync',
      push: async (s: { files: string[] }) => {
        if (failing.has(s.files[0])) throw new Error('refused')
        pushed.push(s.files[0])
      },
    }
    const t0 = 1_000_000_000_000
    // Pass 1 tries the first 20 dead rows; pass 2 skips those (backing off), spends its budget on
    // the other 10 dead rows and then reaches the healthy ones. Without backoff the head of the
    // queue would be the same 20 dead rows on every pass and the healthy rows would never run.
    expect(await retryOffsiteCopies(20, t0)).toBe(0)
    expect(pushed).toEqual([])
    expect(await retryOffsiteCopies(20, t0 + 1)).toBe(3)
    for (const id of healthy) expect(err(id)).toBeNull()
    expect(pushed).toHaveLength(3)
  })

  it('the candidate window is larger than the per-pass limit, so one pass can look past the head', async () => {
    await addRow(`${OFFSITE_ERROR_PREFIX}: x`)
    h.target = ok()
    await retryOffsiteCopies(1)
    const call = h.findManyCalls[0] as { take: number }
    expect(call.take).toBeGreaterThan(20)
  })

  it('a failing row is tried again once its backoff has passed, with growing waits capped at 6 h', async () => {
    expect(offsiteBackoffMs(1)).toBe(15 * 60_000)
    expect(offsiteBackoffMs(2)).toBe(30 * 60_000)
    expect(offsiteBackoffMs(3)).toBe(60 * 60_000)
    expect(offsiteBackoffMs(50)).toBe(6 * 60 * 60_000)
    expect(offsiteBackoffMs(0)).toBe(15 * 60_000)

    const id = await addRow(`${OFFSITE_ERROR_PREFIX}: x`)
    const pushes: string[][] = []
    h.target = down()
    const t0 = 2_000_000_000_000
    await retryOffsiteCopies(20, t0)
    h.target = ok(pushes)
    expect(await retryOffsiteCopies(20, t0 + 14 * 60_000)).toBe(0) // still waiting
    expect(pushes).toEqual([])
    expect(await retryOffsiteCopies(20, t0 + 16 * 60_000)).toBe(1)
    expect(err(id)).toBeNull()
  })

  it('a set with roles and manifest is pushed whole, manifest last, even when retried', async () => {
    await addRow(OFFSITE_PENDING)
    const pushes: string[][] = []
    h.target = ok(pushes)
    await retryOffsiteCopies()
    expect(pushes).toHaveLength(1)
    expect(pushes[0]).toHaveLength(3)
    expect(pushes[0][0]).toMatch(/\.dump$/)
    expect(pushes[0][1]).toMatch(/\.roles\.sql$/)
    expect(pushes[0][2]).toMatch(/\.sha256$/)
  })

  it('does nothing when the target is misconfigured or not configured', async () => {
    await addRow(OFFSITE_PENDING)
    expect(await retryOffsiteCopies()).toBe(0)
    h.targetError = new BackupTargetConfigError('x')
    expect(await retryOffsiteCopies()).toBe(0)
    expect(err('r1')).toBe(OFFSITE_PENDING)
  })
})
