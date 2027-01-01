import { NextRequest, NextResponse } from 'next/server'

import { recordAudit } from '@/lib/access'
import { requireProjectTokenManager, revokeProjectToken } from '@/lib/project-tokens'
import { prisma } from '@/lib/db'

interface RouteContext {
  params: Promise<{ id: string; tokenId: string }>
}

/** Revoke one of this project's tokens. The row stays (audit trail); a repeat is a no-op. */
export async function DELETE(request: NextRequest, { params }: RouteContext) {
  const { id, tokenId } = await params
  const auth = await requireProjectTokenManager(request, id)
  if (auth.response) return auth.response

  try {
    const before = await prisma.apiToken.findFirst({
      where: { id: tokenId, projectId: auth.project.id },
      select: { id: true, revokedAt: true },
    })
    const record = await revokeProjectToken(auth.project.id, tokenId)
    if (!record) return NextResponse.json({ error: 'Token not found' }, { status: 404 })
    if (before && !before.revokedAt) {
      await recordAudit({
        action: 'project.api_token.revoked',
        organizationId: auth.project.organizationId,
        actorId: auth.session.user.id,
        actorEmail: auth.session.user.email,
        targetType: 'project',
        targetId: auth.project.id,
        metadata: { tokenId, ...(auth.tokenId ? { viaToken: auth.tokenId } : {}) },
      })
    }
    return NextResponse.json({ revoked: true, record })
  } catch (error) {
    console.error('Failed to revoke a project token:', error instanceof Error ? error.message : 'unknown error')
    return NextResponse.json({ error: 'Failed to revoke the token' }, { status: 500 })
  }
}
