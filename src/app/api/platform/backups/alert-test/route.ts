import { NextRequest, NextResponse } from 'next/server'

import { apiTokenErrorResponse, requirePlatformAccess } from '@/lib/api-tokens'
import { runAlertTest } from '@/lib/backup-alert-test'

export const dynamic = 'force-dynamic'

/**
 * POST /api/platform/backups/alert-test
 *
 * Send one synthetic alert through the configured channels (webhook, email), so an operator can
 * prove the wiring before a real backup fails. Platform administrators only (admin scope), rate
 * limited. The answer names each channel's outcome and never the webhook URL.
 */
export async function POST(request: NextRequest) {
  try {
    await requirePlatformAccess(request, 'admin')
    const outcome = await runAlertTest()
    if (outcome.kind === 'not_configured') {
      return NextResponse.json(
        { error: 'No alert channel is configured (BACKUP_ALERT_WEBHOOK_URL or BACKUP_ALERT_EMAIL_TO).' },
        { status: 409 }
      )
    }
    if (outcome.kind === 'cooldown') {
      return NextResponse.json(
        { error: 'A test alert was sent a moment ago; try again shortly.' },
        { status: 429, headers: { 'retry-after': String(outcome.retryAfterSeconds) } }
      )
    }
    const { delivered, webhook, email } = outcome.result
    return NextResponse.json({ delivered, webhook, email }, { status: delivered ? 200 : 502 })
  } catch (error) {
    return apiTokenErrorResponse(error)
  }
}
