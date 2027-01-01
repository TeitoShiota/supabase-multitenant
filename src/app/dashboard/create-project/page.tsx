import { redirect } from 'next/navigation'

import { AppTopbar } from '@/components/app-topbar'
import { getSessionUser } from '@/lib/auth'
import { CreateProjectClient } from './create-project-client'

export const dynamic = 'force-dynamic'

/** New project form. The session is read here so the topbar shows who is signed in. */
export default async function CreateProjectPage() {
  const user = await getSessionUser()
  if (!user) redirect('/auth/login?next=/dashboard/create-project')

  return (
    <div className="min-h-screen bg-background">
      <AppTopbar
        crumbs={[
          { label: 'Organizations', href: '/organizations' },
          { label: 'All projects', href: '/dashboard' },
          { label: 'New project' },
        ]}
        user={{ email: user.email, name: user.name, role: user.role }}
      />
      <CreateProjectClient />
    </div>
  )
}
