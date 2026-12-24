// Runs the Prisma-backed store against a REAL Postgres. Skipped unless TEST_DATABASE_URL points at a
// throw-away database whose schema was applied with `prisma db push` (see docs/TESTING.md).
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const url = process.env.TEST_DATABASE_URL
const d = url ? describe : describe.skip

d('login throttle on a real database', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let prisma: any
  let lib: typeof import('@/lib/login-throttle')
  beforeAll(async () => {
    process.env.DATABASE_URL = url
    const { PrismaClient } = await import('@prisma/client')
    prisma = new PrismaClient({ datasources: { db: { url } } })
    lib = await import('@/lib/login-throttle')
    await prisma.loginThrottle.deleteMany()
  })
  afterAll(async () => {
    await prisma?.loginThrottle.deleteMany()
    await prisma?.$disconnect()
  })

  const T0 = new Date('2026-12-24T10:00:00Z')

  it('100 concurrent attempts: exactly 5 allowed (atomic counter)', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    const r = await Promise.all(Array.from({ length: 100 }, () => lib.consumeAttempt(store, 'email', 'race@x.dk', T0)))
    expect(r.filter((x) => x.allowed)).toHaveLength(5)
    const row = await prisma.loginThrottle.findUnique({ where: { key: lib.throttleKey('email', 'race@x.dk') } })
    expect(row.attempts).toBe(100)
    expect(row.lockedUntil.getTime()).toBe(T0.getTime() + 15 * 60_000)
  })

  it('survives a restart: a new client/store sees the lock', async () => {
    const { PrismaClient } = await import('@prisma/client')
    const fresh = new PrismaClient({ datasources: { db: { url } } })
    try {
      const store = lib.createPrismaThrottleStore(fresh)
      const r = await lib.consumeAttempt(store, 'email', 'race@x.dk', new Date(T0.getTime() + 60_000))
      expect(r.allowed).toBe(false)
    } finally {
      await fresh.$disconnect()
    }
  })

  it('unlocks after 15 minutes and purges expired rows', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    const later = new Date(T0.getTime() + 15 * 60_000)
    expect((await lib.consumeAttempt(store, 'email', 'race@x.dk', later)).allowed).toBe(true)
    await store.purgeExpired(new Date(T0.getTime() + 60 * 60_000), 15 * 60_000)
    expect(await prisma.loginThrottle.count()).toBe(0)
  })

  it('stores only hashes', async () => {
    const store = lib.createPrismaThrottleStore(prisma)
    await lib.consumeAttempt(store, 'email', 'secret-person@x.dk', T0)
    const rows = await prisma.loginThrottle.findMany()
    expect(JSON.stringify(rows)).not.toContain('secret-person')
  })
})
