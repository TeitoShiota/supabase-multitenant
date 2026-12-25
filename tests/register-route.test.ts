import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const db = vi.hoisted(() => ({
  user: { count: vi.fn(), findUnique: vi.fn(), create: vi.fn() },
  invitation: { findFirst: vi.fn() },
}))
vi.mock('@/lib/db', () => ({ prisma: db }))
const hashPassword = vi.hoisted(() => vi.fn(async (p: string) => `hash(${p.length})`))
vi.mock('@/lib/auth', () => ({ hashPassword }))

import { POST } from '@/app/api/auth/register/route'

const post = (body: unknown) =>
  POST(
    new NextRequest('http://localhost/api/auth/register', {
      method: 'POST',
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
  )

beforeEach(() => {
  vi.clearAllMocks()
  db.user.count.mockResolvedValue(0)
  db.user.findUnique.mockResolvedValue(null)
  db.user.create.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({ id: 'u1', ...data }))
  db.invitation.findFirst.mockResolvedValue({ id: 'inv' })
})

describe('POST /api/auth/register', () => {
  it('trims and lowercases the email before storing it', async () => {
    const res = await post({ email: '  Boss@Example.COM \n', password: 'long enough pw' })
    expect(res.status).toBe(200)
    expect(db.user.create.mock.calls[0][0].data.email).toBe('boss@example.com')
    expect(db.user.findUnique).toHaveBeenCalledWith({ where: { email: 'boss@example.com' } })
  })

  it('looks the invitation up with the normalised address too', async () => {
    db.user.count.mockResolvedValue(3)
    await post({ email: ' Guest@Example.com ', password: 'long enough pw' })
    expect(db.invitation.findFirst.mock.calls[0][0].where.email).toBe('guest@example.com')
  })

  it('refuses a password shorter than 8 characters', async () => {
    const res = await post({ email: 'a@example.com', password: 'short' })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toMatch(/at least 8/)
    expect(db.user.create).not.toHaveBeenCalled()
    expect(hashPassword).not.toHaveBeenCalled()
  })

  it('refuses a whitespace-only password', async () => {
    const res = await post({ email: 'a@example.com', password: '          ' })
    expect(res.status).toBe(400)
    expect(db.user.create).not.toHaveBeenCalled()
  })

  it('refuses more than 72 bytes with a clear error, even when under 72 characters', async () => {
    const res = await post({ email: 'a@example.com', password: 'æ'.repeat(40) })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toMatch(/72 bytes/)
    expect(hashPassword).not.toHaveBeenCalled()
    expect((await post({ email: 'a@example.com', password: 'a'.repeat(73) })).status).toBe(400)
    expect((await post({ email: 'a@example.com', password: 'a'.repeat(72) })).status).toBe(200)
  })

  it('refuses wrong types instead of crashing with a 500', async () => {
    for (const body of [
      { email: { a: 1 }, password: 'long enough pw' },
      { email: ['a@example.com'], password: 'long enough pw' },
      { email: 'a@example.com', password: 12345678 },
      { email: 'a@example.com', password: ['long enough pw'] },
      { email: 'a@example.com', password: 'long enough pw', name: { x: 1 } },
      { email: 'a@example.com', password: 'long enough pw', name: 'n'.repeat(500) },
      { email: 'x'.repeat(300) + '@example.com', password: 'long enough pw' },
      { email: 'a\u0000@example.com', password: 'long enough pw' },
      { email: 'not-an-email', password: 'long enough pw' },
    ]) {
      const res = await post(body)
      expect(res.status, JSON.stringify(body).slice(0, 60)).toBe(400)
    }
    expect(db.user.create).not.toHaveBeenCalled()
  })

  it('answers malformed JSON with 400, not 500', async () => {
    expect((await post('{not json')).status).toBe(400)
  })

  it('never echoes the password or its hash', async () => {
    const res = await post({ email: 'a@example.com', password: 'long enough pw' })
    const text = JSON.stringify(await res.json())
    expect(text).not.toContain('long enough pw')
    expect(text).not.toContain('hash(')
  })

  it('stays invite-only after the first account', async () => {
    db.user.count.mockResolvedValue(1)
    db.invitation.findFirst.mockResolvedValue(null)
    expect((await post({ email: 'a@example.com', password: 'long enough pw' })).status).toBe(403)
  })
})
