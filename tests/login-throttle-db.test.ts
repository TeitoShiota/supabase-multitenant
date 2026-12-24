// Runs the Prisma-backed store against a REAL Postgres. Skipped unless TEST_DATABASE_URL points at a
// throw-away database whose schema was applied with `prisma db push` (see docs/TESTING.md).
//
// Other test files use the same database and vitest runs files in parallel, so this file only ever
// touches its own rows: unique addresses per run, cleanup by key, and a clock in 2001 so the
// table-wide purgeExpired cannot reach rows other tests wrote with a current date.
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const url = process.env.TEST_DATABASE_URL
const d = url ? describe : describe.skip

d('login throttle on a real database', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let prisma: any
  let lib: typeof import('@/lib/login-throttle')

  const run = randomUUID()
  const raceEmail = `race-${run}@x.dk`
  const hashedEmail = `secret-person-${run}@x.dk`
  const keyOf = (email: string) => lib.throttleKey('email', email)
  const ownKeys = () => [raceEmail, hashedEmail].map(keyOf)

  beforeAll(async () => {
    process.env.DATABASE_URL = url
    const { PrismaClient } = await import('@prisma/client')
    prisma = new PrismaClient({ datasources: { db: { url } } })
    lib = await import('@/lib/login-throttle')
  })
  afterAll(async () => {
    await prisma?.loginThrottle.deleteMany({ where: { key: { in: ownKeys() } } })
    await prisma?.$disconnect()
  })

  const T0 = new Date('2001-01-01T10:00:00Z')

  it('100 concurrent attempts: exactly 5 allowed (atomic counter)', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    const r = await Promise.all(Array.from({ length: 100 }, () => lib.consumeAttempt(store, 'email', raceEmail, T0)))
    expect(r.filter((x) => x.allowed)).toHaveLength(5)
    const row = await prisma.loginThrottle.findUnique({ where: { key: keyOf(raceEmail) } })
    expect(row.attempts).toBe(100)
    expect(row.lockedUntil.getTime()).toBe(T0.getTime() + 15 * 60_000)
  })

  it('survives a restart: a new client/store sees the lock', async () => {
    const { PrismaClient } = await import('@prisma/client')
    const fresh = new PrismaClient({ datasources: { db: { url } } })
    try {
      const store = lib.createPrismaThrottleStore(fresh)
      const r = await lib.consumeAttempt(store, 'email', raceEmail, new Date(T0.getTime() + 60_000))
      expect(r.allowed).toBe(false)
    } finally {
      await fresh.$disconnect()
    }
  })

  it('unlocks after 15 minutes and purges expired rows (own keys only)', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    const later = new Date(T0.getTime() + 15 * 60_000)
    expect((await lib.consumeAttempt(store, 'email', raceEmail, later)).allowed).toBe(true)
    // A second row that is still inside its window at purge time must survive the purge.
    const purgeAt = new Date(T0.getTime() + 60 * 60_000)
    await lib.consumeAttempt(store, 'email', hashedEmail, purgeAt)
    await store.purgeExpired(purgeAt, 15 * 60_000)
    expect(await prisma.loginThrottle.findUnique({ where: { key: keyOf(raceEmail) } })).toBeNull()
    expect(await prisma.loginThrottle.findUnique({ where: { key: keyOf(hashedEmail) } })).not.toBeNull()
  })

  it('stores only hashes', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    await lib.consumeAttempt(store, 'email', hashedEmail, T0)
    const rows = await prisma.loginThrottle.findMany({ where: { key: { in: ownKeys() } } })
    expect(rows.length).toBeGreaterThan(0)
    const dump = JSON.stringify(rows)
    expect(dump).not.toContain('secret-person')
    expect(dump).not.toContain(run)
  })
})
