import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest, NextResponse } from 'next/server'

import { hasPermission, resolveEffectivePermissions, type BuiltInRole } from '@/lib/authz'

const h = vi.hoisted(() => ({
  findMany: vi.fn(),
  audit: vi.fn(),
  who: { role: 'owner' as string | null, orgs: ['org1'] as string[] },
}))
vi.mock('@/lib/db', () => ({ prisma: { auditLog: { findMany: h.findMany } } }))
// The real permission rules, behind the same signature as the real guard.
vi.mock('@/lib/access', async () => {
  const authz = await import('@/lib/authz')
  return {
    recordAudit: h.audit,
    requireOrgPermission: async (_req: unknown, orgId: string, permission: Parameters<typeof authz.hasPermission>[1]) => {
      if (!h.who.role) return { response: NextResponse.json({ error: 'Unauthorized' }, { status: 401 }) }
      if (!h.who.orgs.includes(orgId)) return { response: NextResponse.json({ error: 'Organization not found' }, { status: 404 }) }
      const permissions = authz.resolveEffectivePermissions({ role: h.who.role as BuiltInRole, customPermissions: null })
      if (!authz.hasPermission(permissions, permission)) return { response: NextResponse.json({ error: 'Forbidden' }, { status: 403 }) }
      return { session: { user: { id: 'me', email: 'me@example.com' } }, permissions }
    },
  }
})

import { GET } from '@/app/api/organizations/[orgId]/audit/export/route'

const call = (query = '', orgId = 'org1') =>
  GET(new NextRequest(`http://localhost/api/organizations/${orgId}/audit/export${query}`), {
    params: Promise.resolve({ orgId }),
  })

const dbRow = (i: number, over: Record<string, unknown> = {}) => ({
  id: `a${i}`,
  createdAt: new Date(Date.UTC(2026, 11, 26, 10, 0, 0) - i * 1000),
  action: 'member.invite',
  actorEmail: 'owner@example.com',
  actorId: 'u1',
  targetType: 'invitation',
  targetId: `i${i}`,
  metadata: { role: 'admin', apiKey: 'sk-should-not-leave', nested: { password: 'hunter2', note: 'ok' } },
  organizationId: 'org1',
  ...over,
})

beforeEach(() => {
  vi.clearAllMocks()
  h.who = { role: 'owner', orgs: ['org1'] }
  h.findMany.mockResolvedValue([dbRow(1), dbRow(2)])
})

describe('GET /api/organizations/[orgId]/audit/export', () => {
  it('is gated by audit:read: the same roles that can open the viewer, and nobody else', async () => {
    const can = (role: BuiltInRole) =>
      hasPermission(resolveEffectivePermissions({ role, customPermissions: null }), 'audit:read')
    for (const role of ['viewer', 'developer', 'admin', 'owner'] as const) {
      h.who.role = role
      h.findMany.mockClear()
      const res = await call()
      expect(res.status, role).toBe(can(role) ? 200 : 403)
      if (!can(role)) expect(h.findMany).not.toHaveBeenCalled()
    }
    h.who.role = null
    h.audit.mockClear()
    expect((await call()).status).toBe(401)
    h.who.role = 'owner'
    h.who.orgs = ['other']
    expect((await call()).status).toBe(404) // not a member: does not even confirm the org exists
    expect(h.audit).not.toHaveBeenCalled()
  })

  it('exports only the organization in the path, whatever the query says', async () => {
    await call('?organizationId=org2&orgId=org2&where=1')
    expect(h.findMany.mock.calls[0][0].where.organizationId).toBe('org1')
  })

  it('returns CSV by default, as a download that cannot be sniffed or cached', async () => {
    const res = await call()
    expect(res.headers.get('content-type')).toBe('text/csv; charset=utf-8')
    expect(res.headers.get('content-disposition')).toMatch(/^attachment; filename="audit-org1-\d{4}-\d{2}-\d{2}\.csv"$/)
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(res.headers.get('x-content-type-options')).toBe('nosniff')
    const text = await res.text()
    expect(text.split('\r\n')[0]).toBe('id,time,action,actor,target_type,target_id,metadata')
    expect(text.split('\r\n')).toHaveLength(4) // header + 2 rows + trailing empty
  })

  it('returns JSON on request', async () => {
    const res = await call('?format=json')
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8')
    const body = JSON.parse(await res.text())
    expect(body.truncated).toBe(false)
    expect(body.entries).toHaveLength(2)
    expect(body.entries[0]).toMatchObject({ id: 'a1', actor: 'owner@example.com', action: 'member.invite' })
  })

  it('shows what the viewer shows: secret-looking metadata stays redacted in both formats', async () => {
    for (const q of ['?format=csv', '?format=json']) {
      const text = await (await call(q)).text()
      expect(text).not.toContain('sk-should-not-leave')
      expect(text).not.toContain('hunter2')
      expect(text).toContain('[redacted]')
      expect(text).toContain('ok')
    }
  })

  it('turns the date range and action filter into the query, from inclusive and to exclusive', async () => {
    await call('?from=2026-12-01&to=2026-12-31T00:00:00Z&action=member.')
    const where = h.findMany.mock.calls[0][0].where
    expect(where.createdAt).toEqual({ gte: new Date('2026-12-01T00:00:00Z'), lt: new Date('2026-12-31T00:00:00Z') })
    expect(where.action).toEqual({ startsWith: 'member.' })
    await call()
    expect(h.findMany.mock.calls[1][0].where).toEqual({ organizationId: 'org1' })
  })

  it('refuses bad input before touching the database or the audit log', async () => {
    for (const q of ['?format=xml', '?from=soon', '?to=2026-02-31', '?from=2026-12-02&to=2026-12-01', "?action=x'--", '?action=%25']) {
      const res = await call(q)
      expect(res.status, q).toBe(400)
    }
    expect(h.findMany).not.toHaveBeenCalled()
    expect(h.audit).not.toHaveBeenCalled()
  })

  it('caps the result, asks for one extra row to know, and says it cut the list short', async () => {
    const { EXPORT_ROW_CAP } = await import('@/lib/audit-export')
    h.findMany.mockResolvedValue(Array.from({ length: EXPORT_ROW_CAP + 1 }, (_, i) => dbRow(i)))
    const res = await call('?format=json')
    expect(h.findMany.mock.calls[0][0].take).toBe(EXPORT_ROW_CAP + 1)
    expect(res.headers.get('x-audit-truncated')).toBe('true')
    const body = JSON.parse(await res.text())
    expect(body.entries).toHaveLength(EXPORT_ROW_CAP)
    expect(body.truncated).toBe(true)
  })

  it('records the export itself: who, what filter, how many rows, never the data', async () => {
    await call('?format=json&from=2026-12-01&action=member.')
    expect(h.audit).toHaveBeenCalledTimes(1)
    const entry = h.audit.mock.calls[0][0]
    expect(entry).toMatchObject({
      action: 'audit.export',
      organizationId: 'org1',
      actorId: 'me',
      actorEmail: 'me@example.com',
      targetType: 'organization',
      targetId: 'org1',
      metadata: { format: 'json', from: '2026-12-01T00:00:00.000Z', to: null, action: 'member.', rows: 2, truncated: false },
    })
    expect(JSON.stringify(entry)).not.toContain('owner@example.com"') // no entry content copied into the record
  })

  it('keeps the file name safe even for a hostile organization id', async () => {
    h.who.orgs = ['a"b\r\nSet-Cookie: x=1']
    const res = await call('', 'a"b\r\nSet-Cookie: x=1')
    expect(res.headers.get('content-disposition')).toMatch(/^attachment; filename="audit-[A-Za-z0-9_-]*-\d{4}-\d{2}-\d{2}\.csv"$/)
    expect(res.headers.get('set-cookie')).toBeNull()
  })

  it('a failing query is an error, never an empty export that looks like "no events"', async () => {
    h.findMany.mockRejectedValue(new Error('db down'))
    await expect(call()).rejects.toThrow('db down')
    expect(h.audit).not.toHaveBeenCalled()
  })
})
