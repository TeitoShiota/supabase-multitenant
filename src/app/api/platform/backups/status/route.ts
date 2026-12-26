import { NextRequest, NextResponse } from 'next/server'

import { apiTokenErrorResponse, requirePlatformAccess } from '@/lib/api-tokens'
import { alertingConfigured, parseAlertConfig } from '@/lib/backup-alerts'
import { loadBackupSummaries } from '@/lib/backup-health'
import { prisma } from '@/lib/db'

export const dynamic = 'force-dynamic'

/**
 * GET /api/platform/backups/status
 *
 * The last backup status of every project, for a monitor or an operator's script. Platform access
 * only (administrator session or API token). Carries state, times and a scrubbed one-line reason;
 * never file names, paths or checksums, and never the alert webhook.
 */
export async function GET(request: NextRequest) {
  try {
    await requirePlatformAccess(request, 'read')
    const projects = await prisma.project.findMany({
      orderBy: { createdAt: 'asc' },
      select: { id: true, slug: true, name: true, organizationId: true, status: true },
    })
    const summaries = await loadBackupSummaries(projects.map((p) => p.id))
    const config = parseAlertConfig()
    return NextResponse.json({
      alerting: { webhook: config.webhookUrl !== null, email: config.emailTo.length > 0 },
      alertingConfigured: alertingConfigured(config),
      projects: projects.map((p) => ({
        id: p.id,
        slug: p.slug,
        name: p.name,
        organizationId: p.organizationId,
        status: p.status,
        backup: summaries.get(p.id),
      })),
    })
  } catch (error) {
    return apiTokenErrorResponse(error)
  }
}
