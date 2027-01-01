import { notFound, redirect } from 'next/navigation'

import { AppTopbar } from '@/components/app-topbar'
import { loadOrgAccess } from '@/lib/access'
import { getSessionUser } from '@/lib/auth'
import { prisma } from '@/lib/db'
import { ConfigureProjectClient } from './configure-client'

export const dynamic = 'force-dynamic'

/**
 * Project environment form.
 *
 * The topbar names the project and its organization, so the project is read here, and only for a
 * caller who may see it: anyone else gets the same 404 as for an id that does not exist, so the
 * page cannot be used to learn another tenant's project names. Saving and deploying are
 * permission-checked by the API.
 */
export default async function ConfigureProjectPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const user = await getSessionUser()
  if (!user) redirect(`/auth/login?next=/dashboard/projects/${encodeURIComponent(id)}/configure`)

  const project = await prisma.project.findUnique({
    where: { id },
    select: { id: true, name: true, organizationId: true, ownerId: true },
  })
  if (!project) notFound()

  const allowed = project.organizationId
    ? (await loadOrgAccess(user.id, project.organizationId)) !== null
    : project.ownerId === user.id
  if (!allowed) notFound()

  const organization = project.organizationId
    ? await prisma.organization.findUnique({
        where: { id: project.organizationId },
        select: { id: true, name: true },
      })
    : null

  return (
    <div className="min-h-screen bg-background">
      <AppTopbar
        crumbs={[
          { label: 'Organizations', href: '/organizations' },
          ...(organization ? [{ label: organization.name, href: `/org/${organization.id}` }] : []),
          { label: project.name, href: `/project/${project.id}` },
          { label: 'Configure' },
        ]}
        user={{ email: user.email, name: user.name, role: user.role }}
      />
      <ConfigureProjectClient params={params} />
    </div>
  )
}
