import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => ({
  session: vi.fn(),
  audit: vi.fn(),
  status: vi.fn(),
  start: vi.fn(),
  confirm: vi.fn(),
  disable: vi.fn(),
  regen: vi.fn(),
}))
vi.mock('@/lib/auth', () => ({ getSessionUser: h.session, verifyPassword: vi.fn() }))
vi.mock('@/lib/access', () => ({ recordAudit: h.audit }))
vi.mock('@/lib/db', () => ({ prisma: {} }))
vi.mock('@/lib/login-throttle', () => ({ createPrismaThrottleStore: () => ({}) }))
vi.mock('@/lib/panel-mfa-store', () => ({ createPrismaMfaStore: () => ({}) }))
vi.mock('@/lib/panel-mfa', () => ({
  mfaStatus: h.status,
  startEnrolment: h.start,
  confirmEnrolment: h.confirm,
  disableMfa: h.disable,
  regenerateRecoveryCodes: h.regen,
}))

import { GET, POST } from '@/app/api/account/mfa/route'

const call = (body: unknown, headers: Record<string, string> = {}) =>
  POST(
    new NextRequest('http://localhost/api/account/mfa', {
      method: 'POST',
      headers,
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
  )

beforeEach(() => {
  vi.clearAllMocks()
  h.session.mockResolvedValue({ id: 'me', email: 'me@example.com' })
  h.status.mockResolvedValue({ status: 200, body: { enabled: false } })
  for (const f of [h.start, h.confirm, h.disable, h.regen]) {
    f.mockResolvedValue({ status: 200, body: { ok: true, recoveryCodes: ['aaaaa-bbbbb'], secret: 'SECRETSECRET' } })
  }
})

describe('/api/account/mfa', () => {
  it('refuses everything without a session, and calls nothing', async () => {
    h.session.mockResolvedValue(null)
    expect((await GET()).status).toBe(401)
    for (const action of ['start', 'confirm', 'disable', 'regenerate']) {
      expect((await call({ action, password: 'x', code: '123456' })).status).toBe(401)
    }
    for (const f of [h.status, h.start, h.confirm, h.disable, h.regen, h.audit]) expect(f).not.toHaveBeenCalled()
  })

  it('never lets the response be cached (it carries a setup key and recovery codes)', async () => {
    expect((await call({ action: 'confirm', code: '123456' })).headers.get('cache-control')).toBe('no-store')
    expect((await GET()).headers.get('cache-control')).toBe('no-store')
  })

  it('acts on the session user, ignoring any id, email or user the body names', async () => {
    await call({ action: 'disable', password: 'pw', code: '123456', userId: 'victim', id: 'victim', email: 'v@x.dk', user: { id: 'victim' } })
    expect(h.disable).toHaveBeenCalledWith(expect.anything(), 'me', 'pw', '123456')
    await call({ action: 'start', password: 'pw', userId: 'victim' })
    expect(h.start.mock.calls[0][1]).toBe('me')
    await call({ action: 'confirm', code: '123456', userId: 'victim' })
    expect(h.confirm.mock.calls[0][1]).toBe('me')
    await call({ action: 'regenerate', password: 'pw', code: '123456', userId: 'victim' })
    expect(h.regen.mock.calls[0][1]).toBe('me')
  })

  it('takes the action from a closed list', async () => {
    for (const action of [undefined, '', 'START', 'start ', 'delete', 'constructor', '__proto__', 1, ['start'], { a: 1 }, null]) {
      expect((await call({ action })).status).toBe(400)
    }
    for (const f of [h.start, h.confirm, h.disable, h.regen]) expect(f).not.toHaveBeenCalled()
  })

  it('refuses bodies that are not a JSON object, and oversized ones', async () => {
    for (const bad of ['', '{', 'null', '[]', '"start"', '42']) {
      const res = await call(bad)
      expect(res.status).toBe(400)
    }
    expect((await call({ action: 'start', password: 'x'.repeat(10000) })).status).toBe(413)
    expect((await call('{"action":"start"}', { 'content-length': '999999' })).status).toBe(413)
  })

  it('audits enable, disable and regenerate but never the secret or a code', async () => {
    await call({ action: 'confirm', code: '123456' })
    await call({ action: 'disable', password: 'pw', code: '123456' })
    await call({ action: 'regenerate', password: 'pw', code: '123456' })
    expect(h.audit.mock.calls.map((c) => c[0].action)).toEqual([
      'account.mfa.enabled',
      'account.mfa.disabled',
      'account.mfa.recovery_regenerated',
    ])
    for (const [entry] of h.audit.mock.calls) {
      expect(entry).toMatchObject({ actorId: 'me', targetType: 'user', targetId: 'me' })
      const text = JSON.stringify(entry)
      expect(text).not.toContain('SECRETSECRET')
      expect(text).not.toContain('aaaaa-bbbbb')
      expect(text).not.toContain('123456')
    }
  })

  it('does not audit a start, a failure or a rate limit', async () => {
    await call({ action: 'start', password: 'pw' })
    h.confirm.mockResolvedValue({ status: 400, body: { error: 'no' } })
    h.disable.mockResolvedValue({ status: 429, body: { error: 'slow down' } })
    await call({ action: 'confirm', code: '000000' })
    await call({ action: 'disable', password: 'pw', code: '000000' })
    expect(h.audit).not.toHaveBeenCalled()
  })

  it('passes the service status through', async () => {
    h.disable.mockResolvedValue({ status: 429, body: { error: 'slow down' } })
    expect((await call({ action: 'disable', password: 'pw', code: '1' })).status).toBe(429)
  })
})
