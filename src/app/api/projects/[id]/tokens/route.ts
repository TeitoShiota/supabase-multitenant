import { NextRequest, NextResponse } from 'next/server'

import { recordAudit } from '@/lib/access'
import { BodyError, readLimitedBody } from '@/lib/request-body'
import {
  ProjectTokenInputError,
  createProjectToken,
  listProjectTokens,
  parseMintBody,
  requireProjectTokenManager,
} from '@/lib/project-tokens'

interface RouteContext {
  params: Promise<{ id: string }>
}

const BODY_LIMIT = 4096

/**
 * GET: this project's API tokens (never the secret or its hash).
 * POST: mint a project token. The secret is in this response and nowhere else, ever.
 *
 * Needs `project:update` in the project's organization, as a person: a panel session, or a
 * platform admin token acting as its creator. A project token is refused (ADR-0006).
 */
export async function GET(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  const auth = await requireProjectTokenManager(request, id)
  if (auth.response) return auth.response
  return NextResponse.json({ tokens: await listProjectTokens(auth.project.id) })
}

export async function POST(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  // Authorise before reading the body.
  const auth = await requireProjectTokenManager(request, id)
  if (auth.response) return auth.response

  try {
    let parsed: unknown
    try {
      // Counts what arrives, not Content-Length, and stops reading at the cap.
      parsed = JSON.parse((await readLimitedBody(request, BODY_LIMIT)).toString('utf8'))
    } catch (error) {
      if (error instanceof BodyError) {
        return NextResponse.json({ error: error.status === 413 ? 'Request body too large' : error.message }, { status: error.status })
      }
      return NextResponse.json({ error: 'The body must be valid JSON' }, { status: 400 })
    }
    const input = parseMintBody(parsed)
    const { token, record } = await createProjectToken(auth.project.id, auth.session.user.id, auth.access, input)

    await recordAudit({
      action: 'project.api_token.created',
      organizationId: auth.project.organizationId,
      actorId: auth.session.user.id,
      actorEmail: auth.session.user.email,
      targetType: 'project',
      targetId: auth.project.id,
      metadata: { tokenId: record.id, name: record.name, scope: record.scope, expiresAt: record.expiresAt, ...(auth.tokenId ? { viaToken: auth.tokenId } : {}) },
    })
    return NextResponse.json({ token, record }, { status: 201, headers: { 'Cache-Control': 'no-store' } })
  } catch (error) {
    if (error instanceof ProjectTokenInputError) return NextResponse.json({ error: error.message }, { status: error.status })
    console.error('Failed to create a project token:', error instanceof Error ? error.message : 'unknown error')
    return NextResponse.json({ error: 'Failed to create the token' }, { status: 500 })
  }
}
