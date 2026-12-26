import { NextRequest, NextResponse } from 'next/server'
import { apiTokenErrorResponse, requirePlatformAccess } from '@/lib/api-tokens'
import { prisma } from '@/lib/db'
import { securityAdvisorResponse } from '@/lib/security-advisor-response'

export async function GET(request: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    // Schema and policy text is data about the project's database, like the logs: admin scope.
    await requirePlatformAccess(request, 'admin')
    const { id } = await ctx.params
    const project = await prisma.project.findFirst({ where: { OR: [{ slug: id }, { id }] } })
    if (!project) return NextResponse.json({ error: 'No such project' }, { status: 404 })
    return await securityAdvisorResponse(project.slug)
  } catch (error) {
    return apiTokenErrorResponse(error)
  }
}
