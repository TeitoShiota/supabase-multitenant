import { NextRequest, NextResponse } from 'next/server'

import { recordAudit, requireProjectPermission } from '@/lib/access'
import { readMfa, saveMfa, writeAuditFlags } from '@/lib/auth-provider-settings'

interface RouteContext {
  params: Promise<{ id: string }>
}

/**
 * Multi-factor authentication settings for one project's Auth service (TOTP enrolment and
 * verification, the cap on factors per user).
 *
 * Reading is `env:read`, writing `env:write`, as for the sign-in providers: the settings live in the
 * project's environment. Saving recreates only the auth container.
 */

export async function GET(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const auth = await requireProjectPermission(request, id, 'env:read')
    if (auth.response) return auth.response

    const mfa = await readMfa(id)
    if (!mfa) return NextResponse.json({ error: 'No such project' }, { status: 404 })
    return NextResponse.json({ mfa })
  } catch (error) {
    console.error('Get auth MFA error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

export async function POST(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const auth = await requireProjectPermission(request, id, 'env:write')
    if (auth.response) return auth.response

    const body = await request.json().catch(() => null)
    const result = await saveMfa(id, body)
    if (!result.ok) {
      // Files or records were changed and the save still failed: the change is real, so it is logged,
      // with the reason (recreate failed, or the undo did not complete) and no error text.
      if (result.written) {
        await recordAudit({
          action: 'project.auth_mfa_write',
          organizationId: auth.project.organizationId,
          actorId: auth.session.user.id,
          actorEmail: auth.session.user.email,
          targetType: 'project',
          targetId: id,
          metadata: { requested: body, ...writeAuditFlags(result) },
        })
      }
      return NextResponse.json({ error: result.error }, { status: result.status })
    }

    await recordAudit({
      action: 'project.auth_mfa_write',
      organizationId: auth.project.organizationId,
      actorId: auth.session.user.id,
      actorEmail: auth.session.user.email,
      targetType: 'project',
      targetId: id,
      metadata: { ...result.mfa, recreated: result.recreated },
    })

    return NextResponse.json({ mfa: result.mfa, recreated: result.recreated })
  } catch (error) {
    console.error('Save auth MFA error:', error)
    return NextResponse.json({ error: 'Could not apply the MFA settings' }, { status: 500 })
  }
}
