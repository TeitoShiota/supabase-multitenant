import { redirect } from 'next/navigation'

import { AppTopbar } from '@/components/app-topbar'
import { getSessionUser } from '@/lib/auth'
import { SettingsClient } from './settings-client'

export const dynamic = 'force-dynamic'

/** Panel-wide settings (the panel's own domain). Who may change them is enforced by the API. */
export default async function SettingsPage() {
  const user = await getSessionUser()
  if (!user) redirect('/auth/login?next=/dashboard/settings')

  return (
    <div className="min-h-screen bg-background">
      <AppTopbar
        crumbs={[{ label: 'Organizations', href: '/organizations' }, { label: 'Panel settings' }]}
        user={{ email: user.email, name: user.name, role: user.role }}
      />
      <SettingsClient />
    </div>
  )
}
