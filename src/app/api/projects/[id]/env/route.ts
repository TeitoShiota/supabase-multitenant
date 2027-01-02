import { NextRequest, NextResponse } from 'next/server'
import { updateProjectEnvVars } from '@/lib/project'
import { validateEnvBody } from '@/lib/env-update'
import { prisma } from '@/lib/db'
import { recordAudit } from '@/lib/access'
import { requireProjectAccess, viaToken } from '@/lib/project-tokens'

interface RouteContext {
  params: Promise<{
    id: string
  }>
}

/**
 * Environment variables, which include the project's API keys.
 *
 * Reading them is `env:read` — a distinct permission precisely because it
 * exposes secrets: a viewer can inspect a project without being able to drain
 * its service-role key.
 */
export async function GET(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const auth = await requireProjectAccess(request, id, 'env:read')
    if (auth.response) return auth.response

    const envVars = await prisma.projectEnvVar.findMany({
      where: { projectId: id }
    })

    const envVarsObject: Record<string, string> = {}
    envVars.forEach(envVar => {
      envVarsObject[envVar.key] = envVar.value
    })

    return NextResponse.json({ envVars: envVarsObject })
  } catch (error) {
    console.error('Get env vars error:', error)
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    )
  }
}

export async function POST(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const auth = await requireProjectAccess(request, id, 'env:write')
    if (auth.response) return auth.response

    const envVars = await request.json()

    const invalid = validateEnvBody(envVars)
    if (invalid) {
      return NextResponse.json({ error: invalid }, { status: 400 })
    }

    // The panel editor sends the full set it loaded, so for a session a missing key is a
    // deliberate removal. A pipeline names only what it sets: a token write merges and never
    // removes (ADR-0006), so one CI variable cannot wipe the project's keys.
    const result = await updateProjectEnvVars(id, envVars, { removeMissing: !auth.tokenId })

    if (!result.success) {
      // The detail (a path under DATA_PATH, a database host) went to the server log in the writer;
      // a machine caller gets a fixed text.
      return NextResponse.json({ error: 'Could not write the project variables' }, { status: 500 })
    }

    await recordAudit({
      // Names only — never the values.
      action: 'project.env_write',
      organizationId: auth.project.organizationId,
      actorId: auth.session.user.id,
      actorEmail: auth.session.user.email,
      targetType: 'project',
      targetId: id,
      metadata: { keys: Object.keys(envVars), ...viaToken(auth) },
    })

    return NextResponse.json({ success: true })
  } catch (error) {
    console.error('Update env vars error:', error)
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    )
  }
}
