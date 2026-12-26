/**
 * The "send a test message" action behind the alert-test route: proves the webhook and the email
 * path work without waiting for a real failure. Rate limited, because every call reaches an
 * outside service (and a person's inbox) and the caller is an API token that could loop.
 */

import { processState } from '@/lib/process-state'
import { alertingConfigured, parseAlertConfig, sendBackupAlerts, testAlert, type SendResult } from '@/lib/backup-alerts'

export const ALERT_TEST_COOLDOWN_MS = 30_000

// Per process, not per bundle: the cooldown must hold however many copies of this module exist.
const state = processState('backup-alert-test', () => ({ lastAt: 0, inFlight: false }))

export function resetAlertTestCooldownForTests(): void {
  state.lastAt = 0
  state.inFlight = false
}

export type AlertTestOutcome =
  | { kind: 'not_configured' }
  | { kind: 'cooldown'; retryAfterSeconds: number }
  | { kind: 'sent'; result: SendResult }

export async function runAlertTest(now: number = Date.now()): Promise<AlertTestOutcome> {
  const config = parseAlertConfig()
  if (!alertingConfigured(config)) return { kind: 'not_configured' }

  // Claimed before the first await: concurrent callers see it and are turned away.
  if (state.inFlight || now - state.lastAt < ALERT_TEST_COOLDOWN_MS) {
    return { kind: 'cooldown', retryAfterSeconds: Math.max(1, Math.ceil((ALERT_TEST_COOLDOWN_MS - (now - state.lastAt)) / 1000)) }
  }
  state.inFlight = true
  state.lastAt = now
  try {
    return { kind: 'sent', result: await sendBackupAlerts([testAlert()], { config, now: new Date(now) }) }
  } finally {
    state.inFlight = false
  }
}
