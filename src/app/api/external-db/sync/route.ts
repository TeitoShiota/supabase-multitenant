import { NextResponse } from 'next/server'

import { getSessionUser } from '@/lib/auth'
import { prisma } from '@/lib/db'
import { syncExternalDb } from '@/lib/external-db-apply'
import { projectLifecycleGuard } from '@/lib/external-db-guard'
import { projectsForGateway } from '@/lib/tenant-gateway-apply'
import { isSystemAdmin } from '@/lib/system-admin'

export const dynamic = 'force-dynamic'

/**
 * Re-derive the shared pooler's registrations from the database (#164, ADR-0004).
 *
 * Creates the pooler if it is missing, rejoins every project network and re-registers every
 * tenant. A project that cannot be registered is reported in `skipped` and the rest carry on.
 * Admin-only and a 404 for everyone else, like `POST /api/gateway/sync`: whether the external
 * endpoint exists is not something a tenant should be able to probe.
 */
export async function POST() {
  const user = await getSessionUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const record = await prisma.user.findUnique({
    where: { id: user.id },
    select: { role: true, disabled: true },
  })
  if (!record || record.disabled || !isSystemAdmin(record.role)) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 })
  }

  try {
    const projects = await projectsForGateway()
    // A project being deleted is skipped, not re-registered: its relay would pin the network.
    const result = await syncExternalDb(
      projects.map((p) => ({ slug: p.slug, env: p.env })),
      undefined,
      projectLifecycleGuard()
    )
    // Slugs and reasons only: the result never carries a password (the apply layer redacts it).
    return NextResponse.json(result)
  } catch (error) {
    console.error('External database sync failed:', error)
    return NextResponse.json(
      { error: error instanceof Error ? error.message.slice(0, 300) : 'External database sync failed' },
      { status: 500 }
    )
  }
}
