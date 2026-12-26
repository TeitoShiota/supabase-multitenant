import { NextResponse } from 'next/server'

import { AdvisorUnavailableError, runSecurityAdvisor } from './security-advisor'

/**
 * The JSON answer of the Security Advisor routes. A project whose database is not reachable
 * (paused, stopped, still provisioning) is 503, not an empty report: "nothing found" and "could not
 * look" must never read the same. No error text from Docker or psql is passed on.
 */
export async function securityAdvisorResponse(slug: string) {
  try {
    const report = await runSecurityAdvisor(slug)
    return NextResponse.json({ report }, { headers: { 'Cache-Control': 'no-store' } })
  } catch (error) {
    if (error instanceof AdvisorUnavailableError) {
      return NextResponse.json({ error: 'The project database is not reachable. Start the project and try again.' }, { status: 503 })
    }
    console.error('Security advisor error:', slug, error instanceof Error ? error.name : 'unknown')
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
