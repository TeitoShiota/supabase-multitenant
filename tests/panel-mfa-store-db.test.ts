// Runs the Prisma-backed MFA store against a REAL Postgres. Skipped unless TEST_DATABASE_URL points at
// a throw-away database whose schema was applied with `prisma db push` (see docs/TESTING.md). Only
// touches its own user rows (random ids and addresses).
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

const url = process.env.TEST_DATABASE_URL
const d = url ? describe : describe.skip

d('panel MFA store on a real database', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let prisma: any
  let store: import('@/lib/panel-mfa').MfaStore
  const ids: string[] = []

  async function makeUser(extra: Record<string, unknown> = {}) {
    const id = randomUUID()
    ids.push(id)
    await prisma.user.create({ data: { id, email: `mfa-${id}@x.dk`, password: 'x', ...extra } })
    return id
  }

  beforeAll(async () => {
    const { PrismaClient } = await import('@prisma/client')
    prisma = new PrismaClient({ datasources: { db: { url } } })
    store = (await import('@/lib/panel-mfa-store')).createPrismaMfaStore(prisma)
  })
  afterAll(async () => {
    await prisma.user.deleteMany({ where: { id: { in: ids } } })
    await prisma.$disconnect()
  })

  it('round-trips the whole enrolment lifecycle', async () => {
    const id = await makeUser()
    expect(await store.savePending(id, 'v1.a.b.c')).toBe(true)
    expect(await store.activate(id, 'v1.other.b.c', 5, ['h1', 'h2'])).toBe(false) // not the pending secret
    expect(await store.activate(id, 'v1.a.b.c', 5, ['h1', 'h2'])).toBe(true)
    const row = await store.load(id)
    expect(row).toMatchObject({ totpSecret: 'v1.a.b.c', totpLastStep: 5, totpRecoveryHashes: ['h1', 'h2'] })
    expect(row?.totpEnabledAt).toBeInstanceOf(Date)
    expect(await store.savePending(id, 'v1.z.z.z')).toBe(false) // already on: cannot be replaced
    expect(await store.replaceRecovery(id, ['n1'])).toBe(true)
    expect((await store.load(id))?.totpRecoveryHashes).toEqual(['n1'])
    expect(await store.clear(id)).toBe(true)
    expect(await store.load(id)).toMatchObject({ totpSecret: null, totpEnabledAt: null, totpLastStep: null, totpRecoveryHashes: [] })
    expect(await store.clear(id)).toBe(false)
    expect(await store.replaceRecovery(id, ['n1'])).toBe(false)
  })

  it('lets one of 20 parallel claims of the same step win', async () => {
    const id = await makeUser({ totpSecret: 's', totpEnabledAt: new Date(), totpLastStep: 1 })
    const wins = (await Promise.all(Array.from({ length: 20 }, () => store.claimStep(id, 9)))).filter(Boolean)
    expect(wins).toHaveLength(1)
    expect(await store.claimStep(id, 9)).toBe(false)
    expect(await store.claimStep(id, 8)).toBe(false) // never goes backwards
    expect(await store.claimStep(id, 10)).toBe(true)
  })

  it('lets one of 20 parallel spends of the same recovery code win, and keeps the others', async () => {
    const id = await makeUser({ totpSecret: 's', totpEnabledAt: new Date(), totpRecoveryHashes: ['a', 'b', 'c'] })
    const wins = (await Promise.all(Array.from({ length: 20 }, () => store.consumeRecovery(id, 'b')))).filter(Boolean)
    expect(wins).toHaveLength(1)
    expect((await store.load(id))?.totpRecoveryHashes).toEqual(['a', 'c'])
    expect(await store.consumeRecovery(id, 'zzz')).toBe(false)
  })

  it('refuses to spend a step or code on an account whose MFA is off', async () => {
    const id = await makeUser({ totpRecoveryHashes: ['a'] })
    expect(await store.claimStep(id, 3)).toBe(false)
    expect(await store.consumeRecovery(id, 'a')).toBe(false)
  })

  it('lets one of 20 parallel activations win', async () => {
    const id = await makeUser()
    await store.savePending(id, 'v1.p.p.p')
    const wins = (await Promise.all(Array.from({ length: 20 }, () => store.activate(id, 'v1.p.p.p', 1, ['x'])))).filter(Boolean)
    expect(wins).toHaveLength(1)
  })

  it('never touches another account', async () => {
    const a = await makeUser({ totpSecret: 's', totpEnabledAt: new Date(), totpRecoveryHashes: ['a'] })
    const b = await makeUser({ totpSecret: 's', totpEnabledAt: new Date(), totpRecoveryHashes: ['a'] })
    await store.clear(a)
    expect((await store.load(b))?.totpEnabledAt).toBeInstanceOf(Date)
    expect(await store.consumeRecovery(a, 'a')).toBe(false)
    expect((await store.load(b))?.totpRecoveryHashes).toEqual(['a'])
  })
})
