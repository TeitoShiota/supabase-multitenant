import { NextRequest, NextResponse } from 'next/server'

import { recordAudit, requireOrgPermission } from '@/lib/access'
import { EXPORT_ROW_CAP, exportFilename, parseExportQuery, toCsv, toJsonBody } from '@/lib/audit-export'
import { toAuditView } from '@/lib/audit-view'
import { prisma } from '@/lib/db'

interface RouteContext {
  params: Promise<{ orgId: string }>
}

export const dynamic = 'force-dynamic'

/**
 * GET: download the organization's audit trail as CSV or JSON, for an auditor.
 *
 * `?format=csv|json` (default csv), `?from=` inclusive and `?to=` exclusive (ISO date or
 * timestamp), `?action=` prefix. The organization is the one in the path and nothing in the query
 * can change it. Needs the same `audit:read` as the viewer, and shows the same redacted entries.
 * Newest first, at most EXPORT_ROW_CAP entries; a cut-short result says so (`truncated` in JSON,
 * `X-Audit-Truncated: true` always) and narrowing the date range gets the rest.
 *
 * The export is itself recorded (`audit.export`): who took the evidence out, and with what filter.
 */
export async function GET(request: NextRequest, { params }: RouteContext) {
  const { orgId } = await params
  const auth = await requireOrgPermission(request, orgId, 'audit:read')
  if ('response' in auth && auth.response) return auth.response

  const parsed = parseExportQuery(request.nextUrl.searchParams)
  if (!parsed.ok) return NextResponse.json({ error: parsed.error }, { status: 400 })
  const { format, from, to, action } = parsed.value

  const rows = await prisma.auditLog.findMany({
    where: {
      organizationId: orgId,
      ...(from || to ? { createdAt: { ...(from ? { gte: from } : {}), ...(to ? { lt: to } : {}) } } : {}),
      ...(action ? { action: { startsWith: action } } : {}),
    },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take: EXPORT_ROW_CAP + 1,
  })
  const truncated = rows.length > EXPORT_ROW_CAP
  const entries = rows.slice(0, EXPORT_ROW_CAP).map(toAuditView)

  await recordAudit({
    action: 'audit.export',
    organizationId: orgId,
    actorId: auth.session.user.id,
    actorEmail: auth.session.user.email ?? null,
    targetType: 'organization',
    targetId: orgId,
    metadata: {
      format,
      from: from?.toISOString() ?? null,
      to: to?.toISOString() ?? null,
      action,
      rows: entries.length,
      truncated,
    },
  })

  const filename = exportFilename(orgId, format, new Date())
  return new NextResponse(format === 'csv' ? toCsv(entries) : toJsonBody(entries, truncated), {
    status: 200,
    headers: {
      'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="${filename}"`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Audit-Truncated': String(truncated),
    },
  })
}
