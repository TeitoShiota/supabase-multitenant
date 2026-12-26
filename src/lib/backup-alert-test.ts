/**
 * The "send a test message" action behind the alert-test route: proves the webhook and the email
 * path work without waiting for a real failure. Rate limited, because every call reaches an
 * outside service (and a person's inbox) and the caller is an API token that could loop.
 */

import { alertingConfigured, parseAlertConfig, sendBackupAlerts, testAlert, type SendResult } from '@/lib/backup-alerts'

export const ALERT_TEST_COOLDOWN_MS = 30_000

let lastAt = 0
let inFlight = false

export function resetAlertTestCooldownForTests(): void {
  lastAt = 0
  inFlight = false
}

export type AlertTestOutcome =
  | { kind: 'not_configured' }
  | { kind: 'cooldown'; retryAfterSeconds: number }
  | { kind: 'sent'; result: SendResult }

export async function runAlertTest(now: number = Date.now()): Promise<AlertTestOutcome> {
  const config = parseAlertConfig()
  if (!alertingConfigured(config)) return { kind: 'not_configured' }

  // Claimed before the first await: concurrent callers see it and are turned away.
  if (inFlight || now - lastAt < ALERT_TEST_COOLDOWN_MS) {
    return { kind: 'cooldown', retryAfterSeconds: Math.max(1, Math.ceil((ALERT_TEST_COOLDOWN_MS - (now - lastAt)) / 1000)) }
  }
  inFlight = true
  lastAt = now
  try {
    return { kind: 'sent', result: await sendBackupAlerts([testAlert()], { config, now: new Date(now) }) }
  } finally {
    inFlight = false
  }
}
