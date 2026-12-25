import { NextResponse } from 'next/server'

import { ApiTokenError, apiTokenErrorResponse } from '@/lib/api-tokens'

/**
 * The answer for an error that reached the end of a platform auth route. A token error keeps its
 * status and message (the caller needs "invalid token" / "forbidden"). Anything else is logged and
 * answered with a fixed text: a file error carries the host path, a database error the server name.
 */
export function platformRouteError(error: unknown): Response {
  if (error instanceof ApiTokenError) return apiTokenErrorResponse(error)
  console.error('Platform auth route error:', error instanceof Error ? error.message : 'error')
  return NextResponse.json({ error: 'Could not complete the request' }, { status: 500 })
}
