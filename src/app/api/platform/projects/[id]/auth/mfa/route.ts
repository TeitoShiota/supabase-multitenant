import { NextRequest, NextResponse } from 'next/server'

import { requirePlatformAccess } from '@/lib/api-tokens'
import { readMfa, saveMfa, writeAuditFlags } from '@/lib/auth-provider-settings'
import { prisma } from '@/lib/db'
import { platformRouteError } from '@/lib/platform-route-error'

/**
 * MFA settings of a project, for a platform token. The same operation as the panel's
 * `/api/projects/<id>/auth/mfa`; the path segment is a slug or an id.
 */
async function resolve(idOrSlug: string) {
  return prisma.project.findFirst({ where: { OR: [{ slug: idOrSlug }, { id: idOrSlug }] }, select: { id: true, slug: true } })
}

export async function GET(request: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    await requirePlatformAccess(request, 'read')
    const project = await resolve((await ctx.params).id)
    if (!project) return NextResponse.json({ error: 'No such project' }, { status: 404 })
    return NextResponse.json({ mfa: await readMfa(project.id) })
  } catch (error) {
    return platformRouteError(error)
  }
}

export async function POST(request: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    const actor = await requirePlatformAccess(request, 'admin')
    const project = await resolve((await ctx.params).id)
    if (!project) return NextResponse.json({ error: 'No such project' }, { status: 404 })

    const body = await request.json().catch(() => null)
    const result = await saveMfa(project.id, body).catch((error) => {
      console.error('Save auth MFA (platform) error:', error)
      return null
    })
    // Docker's raw output can carry environment values; the log has it, the caller does not.
    if (!result) return NextResponse.json({ error: 'Could not apply the MFA settings' }, { status: 500 })
    if (!result.ok) {
      // Files or records were changed and the save still failed: the change is real, so it is logged,
      // with the reason (recreate failed, or the undo did not complete) and no error text.
      if (result.written) {
        await prisma.auditLog
          .create({
            data: {
              action: 'project.auth_mfa_write',
              targetType: 'project',
              targetId: project.id,
              actorId: actor.userId,
              metadata: { slug: project.slug, requested: body, ...writeAuditFlags(result), via: actor.kind },
            },
          })
          .catch(() => undefined)
      }
      return NextResponse.json({ error: result.error }, { status: result.status })
    }

    await prisma.auditLog
      .create({
        data: {
          action: 'project.auth_mfa_write',
          targetType: 'project',
          targetId: project.id,
          actorId: actor.userId,
          metadata: { slug: project.slug, ...result.mfa, via: actor.kind },
        },
      })
      .catch(() => undefined)

    return NextResponse.json({ mfa: result.mfa, recreated: result.recreated })
  } catch (error) {
    return platformRouteError(error)
  }
}
