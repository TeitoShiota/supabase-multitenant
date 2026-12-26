import { NextRequest, NextResponse } from 'next/server'
import { requireProjectPermission } from '@/lib/access'
import { securityAdvisorResponse } from '@/lib/security-advisor-response'

/**
 * Security Advisor for one project: public tables without row level security and policies that are
 * true for every row. It shows table and policy names, so it needs the same permission as opening
 * the database in Studio.
 */
export async function GET(request: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params
  try {
    const access = await requireProjectPermission(request, id, 'db:inspect')
    if (access.response) return access.response
    return await securityAdvisorResponse(access.project.slug)
  } catch (error) {
    console.error('Security advisor route error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
