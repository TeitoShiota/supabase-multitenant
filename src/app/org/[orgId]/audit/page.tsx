import { notFound, redirect } from 'next/navigation'

import { AppTopbar } from '@/components/app-topbar'
import { OrgSidebar } from '@/components/org-sidebar'
import { loadOrgAccess } from '@/lib/access'
import { getSessionUser } from '@/lib/auth'
import { hasPermission } from '@/lib/authz'
import { auditLimit, toAuditView } from '@/lib/audit-view'
import { prisma } from '@/lib/db'

export const dynamic = 'force-dynamic'

export default async function OrgAuditPage({
  params,
  searchParams,
}: {
  params: Promise<{ orgId: string }>
  searchParams: Promise<{ before?: string; action?: string }>
}) {
  const { orgId } = await params
  const { before, action } = await searchParams
  const user = await getSessionUser()
  if (!user) redirect(`/auth/login?next=/org/${orgId}/audit`)

  const org = await prisma.organization.findUnique({ where: { id: orgId }, select: { id: true, name: true } })
  if (!org) notFound()
  const access = await loadOrgAccess(user.id, orgId)
  if (!access) notFound()

  const crumbs = [
    { label: 'Organizations', href: '/organizations' },
    { label: org.name, href: `/org/${org.id}` },
    { label: 'Audit log' },
  ]

  if (!hasPermission(access.permissions, 'audit:read')) {
    return (
      <div className="min-h-screen bg-background">
        <AppTopbar crumbs={crumbs} user={user} />
        <div className="flex">
          <OrgSidebar orgId={org.id} active="audit" permissions={access.permissions} />
          <main className="flex-1 px-6 py-10 text-sm text-muted-foreground">
            Your role in this organization cannot view the audit log.
          </main>
        </div>
      </div>
    )
  }

  const limit = auditLimit('50')
  const beforeDate = before && !Number.isNaN(new Date(before).getTime()) ? new Date(before) : null
  const rows = await prisma.auditLog.findMany({
    where: {
      organizationId: orgId,
      ...(beforeDate ? { createdAt: { lt: beforeDate } } : {}),
      ...(action ? { action: { startsWith: action } } : {}),
    },
    orderBy: { createdAt: 'desc' },
    take: limit + 1,
  })
  const entries = rows.slice(0, limit).map(toAuditView)
  const next = rows.length > limit ? entries[entries.length - 1].at : null

  return (
    <div className="min-h-screen bg-background">
      <AppTopbar crumbs={crumbs} user={user} />
      <div className="flex">
        <OrgSidebar orgId={org.id} active="audit" permissions={access.permissions} />
        <main className="min-w-0 flex-1 px-6 py-8">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-foreground">Audit log</h1>
            <p className="text-sm text-muted-foreground">Who did what in {org.name}, newest first.</p>
          </div>
          <form className="flex gap-2" method="get">
            <input
              name="action"
              defaultValue={action ?? ''}
              placeholder="Filter by action, e.g. project."
              className="rounded-md border border-border bg-background px-3 py-1.5 text-sm"
            />
            <button className="rounded-md border border-border px-3 py-1.5 text-sm">Filter</button>
          </form>
        </div>
        <details className="mb-4 rounded-xl border border-border bg-card px-4 py-3 text-sm">
          <summary className="cursor-pointer font-medium text-foreground">Export for an audit</summary>
          <p className="mt-2 text-muted-foreground">
            Download this organization&apos;s entries as a file. The export is itself recorded in the log.
            At most 10,000 entries per file, newest first; narrow the dates to get the rest.
          </p>
          {/* A plain GET form: the browser downloads the attachment, no script involved. */}
          <form
            className="mt-3 flex flex-wrap items-end gap-3"
            method="get"
            action={`/api/organizations/${org.id}/audit/export`}
          >
            <label className="text-xs text-muted-foreground">
              From
              <input type="date" name="from" className="mt-1 block rounded-md border border-border bg-background px-3 py-1.5 text-sm text-foreground" />
            </label>
            <label className="text-xs text-muted-foreground">
              Up to (not including)
              <input type="date" name="to" className="mt-1 block rounded-md border border-border bg-background px-3 py-1.5 text-sm text-foreground" />
            </label>
            <label className="text-xs text-muted-foreground">
              Action starts with
              <input
                name="action"
                defaultValue={action ?? ''}
                placeholder="e.g. member."
                // Same rule as the route (src/lib/audit-export.ts), so the browser says what is wrong
                // instead of downloading a JSON error.
                pattern="[a-z0-9][a-z0-9._:\-]{0,99}"
                maxLength={100}
                title="Lower-case letters, digits and . _ : - only, e.g. member."
                className="mt-1 block rounded-md border border-border bg-background px-3 py-1.5 text-sm text-foreground" />
            </label>
            <label className="text-xs text-muted-foreground">
              Format
              <select name="format" defaultValue="csv" className="mt-1 block rounded-md border border-border bg-background px-3 py-1.5 text-sm text-foreground">
                <option value="csv">CSV</option>
                <option value="json">JSON</option>
              </select>
            </label>
            <button className="rounded-md border border-border px-3 py-1.5 text-sm">Download</button>
          </form>
        </details>
        <div className="overflow-x-auto rounded-xl border border-border bg-card">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border text-xs uppercase tracking-wide text-muted-foreground">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Actor</th>
                <th className="px-4 py-2">Action</th>
                <th className="px-4 py-2">Target</th>
                <th className="px-4 py-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {entries.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-muted-foreground">
                    No entries.
                  </td>
                </tr>
              )}
              {entries.map((e) => (
                <tr key={e.id} className="align-top">
                  <td className="whitespace-nowrap px-4 py-2 text-xs text-muted-foreground">
                    {new Date(e.at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2">{e.actor ?? 'system'}</td>
                  <td className="px-4 py-2 font-mono text-xs">{e.action}</td>
                  <td className="px-4 py-2 text-xs text-muted-foreground">
                    {e.targetType ? `${e.targetType} ${e.targetId ?? ''}` : ''}
                  </td>
                  <td className="max-w-md px-4 py-2 font-mono text-xs text-muted-foreground">
                    {e.metadata ? JSON.stringify(e.metadata) : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {next && (
          <a
            className="mt-4 inline-block text-sm text-brand hover:underline"
            href={`/org/${org.id}/audit?before=${encodeURIComponent(next)}${action ? `&action=${encodeURIComponent(action)}` : ''}`}
          >
            Older entries →
          </a>
        )}
        </main>
      </div>
    </div>
  )
}
