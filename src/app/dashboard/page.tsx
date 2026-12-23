import { redirect } from 'next/navigation'

import { getSessionUser } from '@/lib/auth'
import { DashboardClient } from './dashboard-client'

export const dynamic = 'force-dynamic'

/**
 * All projects. The session is read here, as on the other signed-in pages, so the topbar shows who
 * is signed in instead of its "not signed in" placeholder. Only display fields go to the client.
 */
export default async function DashboardPage() {
  const user = await getSessionUser()
  if (!user) redirect('/auth/login?next=/dashboard')

  return <DashboardClient user={{ email: user.email, name: user.name, role: user.role }} />
}
