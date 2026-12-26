import { notFound, redirect } from 'next/navigation'
import { AppTopbar } from '@/components/app-topbar'
import { getSessionUser } from '@/lib/auth'
import { loadOrgAccess } from '@/lib/access'
import { prisma } from '@/lib/db'
import { displayStatus } from '@/lib/runtime-state'
import { liveRuntimeStates } from '@/lib/runtime-state-live'
import { OrgProjects } from './projects-client'
import { loadBackupSummaries } from '@/lib/backup-health'

export const dynamic = 'force-dynamic'

export default async function OrgPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = await params
  const user = await getSessionUser()
  if (!user) redirect(`/auth/login?next=/org/${orgId}`)

  const org = await prisma.organization.findFirst({
    where: { id: orgId, OR: [{ ownerId: user.id }, { members: { some: { userId: user.id } } }] },
    include: {
      projects: { orderBy: { createdAt: 'desc' } },
      _count: { select: { members: true } },
    },
  })
  if (!org) notFound()

  const access = await loadOrgAccess(user.id, orgId)
  if (!access) notFound()

  // The row says what the project should be; the containers say what it is (#161).
  const runtime = await liveRuntimeStates(org.projects.map((p) => p.slug))

  // Backup state is only read, and only sent to the browser, for a viewer who may see backups.
  const backupSummaries = access.permissions.includes('backup:read')
    ? await loadBackupSummaries(org.projects.map((p) => p.id))
    : null

  return (
    <div className="min-h-screen bg-background">
      <AppTopbar
        crumbs={[
          { label: 'Organizations', href: '/organizations' },
          { label: org.name },
        ]}
        user={user}
      />
      <OrgProjects
        org={{ id: org.id, name: org.name }}
        permissions={access.permissions}
        // +1 for the owner, who is not a membership row.
        memberCount={org._count.members + 1}
        initial={org.projects.map((p) => ({
          id: p.id,
          name: p.name,
          region: p.region ?? '',
          status: displayStatus(p.status, runtime?.[p.slug]),
          createdAt: p.createdAt.toISOString(),
          ...(backupSummaries ? { backup: backupSummaries.get(p.id) ?? null } : {}),
        }))}
      />
    </div>
  )
}
