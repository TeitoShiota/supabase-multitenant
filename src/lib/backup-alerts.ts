/**
 * Backup failure alerts: one generic webhook and optional email, both configured by environment.
 *
 *   BACKUP_ALERT_WEBHOOK_URL      http(s) URL that receives a POST per alert batch. Keep any key it
 *                                 carries (e.g. an incoming-webhook `api_key`) in this variable
 *                                 only: the URL is never logged, returned or put in an error.
 *   BACKUP_ALERT_WEBHOOK_FORMAT   `json` (default): {event, total, alerts: [...], truncated}
 *                                 `text`: {"text": "..."}, the Slack-compatible shape that
 *                                 Slack-style incoming webhooks (Mattermost and others) accept.
 *   BACKUP_ALERT_EMAIL_TO         comma-separated recipients; sent through the platform SMTP account.
 *   BACKUP_ALERT_REPEAT_HOURS     how long to stay quiet about a problem that is still there (24).
 *
 * With neither a webhook nor an email recipient configured, alerting is off and costs nothing.
 * Config problems are logged once per start and disable only the channel they belong to.
 */

import { sendPanelMail, panelMailConfigured } from './panel-mail'
import { type AlertCandidate } from './backup-status'

export const DEFAULT_ALERT_REPEAT_HOURS = 24
export const WEBHOOK_TIMEOUT_MS = 10_000
export const MAX_ALERTS_PER_MESSAGE = 50
export const MAX_EMAIL_RECIPIENTS = 10

export type WebhookFormat = 'json' | 'text'

export interface AlertConfig {
  webhookUrl: string | null
  webhookFormat: WebhookFormat
  emailTo: string[]
  repeatMs: number
  /** Human-readable problems with the configuration; never contains a value from it. */
  problems: string[]
}

const EMAIL_SHAPE = /^[^\s@,;<>"'\\]+@[^\s@,;<>"'\\]+\.[^\s@,;<>"'\\]+$/

export function parseAlertConfig(env: Record<string, string | undefined> = process.env): AlertConfig {
  const problems: string[] = []

  let webhookUrl: string | null = null
  const rawUrl = env.BACKUP_ALERT_WEBHOOK_URL?.trim()
  if (rawUrl) {
    try {
      const url = new URL(rawUrl)
      if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        problems.push('BACKUP_ALERT_WEBHOOK_URL must be an http(s) URL; webhook alerts are off')
      } else if (url.username || url.password) {
        problems.push('BACKUP_ALERT_WEBHOOK_URL must not carry user:password; webhook alerts are off')
      } else {
        webhookUrl = url.toString()
      }
    } catch {
      problems.push('BACKUP_ALERT_WEBHOOK_URL is not a valid URL; webhook alerts are off')
    }
  }

  const rawFormat = env.BACKUP_ALERT_WEBHOOK_FORMAT?.trim().toLowerCase()
  let webhookFormat: WebhookFormat = 'json'
  if (rawFormat === 'text') webhookFormat = 'text'
  else if (rawFormat && rawFormat !== 'json') {
    problems.push('BACKUP_ALERT_WEBHOOK_FORMAT must be "json" or "text"; using "json"')
  }

  let emailTo: string[] = []
  const rawEmail = env.BACKUP_ALERT_EMAIL_TO?.trim()
  if (rawEmail) {
    const parts = rawEmail.split(',').map((part) => part.trim()).filter(Boolean)
    if (parts.length === 0 || parts.length > MAX_EMAIL_RECIPIENTS || !parts.every((p) => EMAIL_SHAPE.test(p))) {
      problems.push(
        `BACKUP_ALERT_EMAIL_TO must be 1-${MAX_EMAIL_RECIPIENTS} comma-separated addresses; email alerts are off`
      )
    } else {
      emailTo = [...new Set(parts)]
    }
  }

  let repeatMs = DEFAULT_ALERT_REPEAT_HOURS * 60 * 60 * 1000
  const rawRepeat = env.BACKUP_ALERT_REPEAT_HOURS?.trim()
  if (rawRepeat) {
    const hours = Number(rawRepeat)
    if (Number.isFinite(hours) && hours > 0 && hours <= 24 * 30) repeatMs = hours * 60 * 60 * 1000
    else problems.push(`BACKUP_ALERT_REPEAT_HOURS must be between 0 and 720; using ${DEFAULT_ALERT_REPEAT_HOURS}`)
  }

  return { webhookUrl, webhookFormat, emailTo, repeatMs, problems }
}

export function alertingConfigured(config: AlertConfig): boolean {
  return config.webhookUrl !== null || config.emailTo.length > 0
}

// --- message ---------------------------------------------------------------------------------

const REASON_TEXT: Record<AlertCandidate['reason'], string> = {
  backup_failed: 'backup failed',
  offsite_failed: 'off-box copy failed',
  backup_stale: 'no backup completed in the expected time',
  backup_missing: 'no backup exists yet',
}

/** Inside a Markdown code span or fence nothing is a mention, a link or a heading. */
function code(value: string): string {
  return `\`${value.replace(/[`\r\n]+/g, ' ')}\``
}

function plain(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]+/g, ' ')
}

function batchOf(alerts: AlertCandidate[]): { shown: AlertCandidate[]; more: number } {
  return { shown: alerts.slice(0, MAX_ALERTS_PER_MESSAGE), more: Math.max(0, alerts.length - MAX_ALERTS_PER_MESSAGE) }
}

export function alertSummary(alerts: AlertCandidate[]): string {
  return alerts.length === 1
    ? `Backup problem on 1 project`
    : `Backup problems on ${alerts.length} projects`
}

export function webhookBody(alerts: AlertCandidate[], format: WebhookFormat, now: Date): unknown {
  const { shown, more } = batchOf(alerts)
  if (format === 'text') {
    const lines = shown.map((a) => {
      const tail = a.error ? `: ${code(a.error)}` : ''
      const last = a.lastCompletedAt ? ` (last good backup ${a.lastCompletedAt})` : ' (no good backup yet)'
      return `- ${code(a.slug)} ${a.kind} ${REASON_TEXT[a.reason]}${tail}${last}`
    })
    if (more > 0) lines.push(`- and ${more} more`)
    return { text: [`**${alertSummary(alerts)}**`, ...lines].join('\n') }
  }
  return {
    event: 'backup.alert',
    summary: alertSummary(alerts),
    at: now.toISOString(),
    total: alerts.length,
    truncated: more,
    alerts: shown.map((a) => ({
      project: a.slug,
      kind: a.kind,
      reason: a.reason,
      error: a.error,
      lastCompletedAt: a.lastCompletedAt,
      lastAttemptAt: a.lastAttemptAt,
    })),
  }
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
}

export function emailContent(alerts: AlertCandidate[]): { subject: string; text: string; html: string } {
  const { shown, more } = batchOf(alerts)
  const rows = shown.map((a) => ({
    head: `${plain(a.slug)} (${a.kind}): ${REASON_TEXT[a.reason]}`,
    error: a.error ? plain(a.error) : null,
    last: a.lastCompletedAt ? `last good backup ${a.lastCompletedAt}` : 'no good backup yet',
  }))
  const text = [
    ...rows.map((r) => `- ${r.head}${r.error ? ` - ${r.error}` : ''} (${r.last})`),
    ...(more > 0 ? [`- and ${more} more`] : []),
  ].join('\n')
  const html = `<ul>${rows
    .map(
      (r) =>
        `<li><strong>${escapeHtml(r.head)}</strong>${r.error ? `<br>${escapeHtml(r.error)}` : ''}<br><span style="color:#6b7280">${escapeHtml(r.last)}</span></li>`
    )
    .join('')}${more > 0 ? `<li>and ${more} more</li>` : ''}</ul>`
  return { subject: `[backup] ${alertSummary(alerts)}`, text, html }
}

// --- delivery --------------------------------------------------------------------------------

export interface SendOptions {
  config: AlertConfig
  fetchImpl?: typeof fetch
  mailer?: typeof sendPanelMail
  mailConfigured?: () => boolean
  now?: Date
}

export interface SendResult {
  /** At least one channel took the message: someone has been told. */
  delivered: boolean
  webhook: 'ok' | 'failed' | 'off'
  email: 'ok' | 'failed' | 'off'
}

function failureNote(error: unknown): string {
  // Never the message: a fetch/network error can carry the URL, and the URL can carry a key.
  if (error instanceof Error) {
    const cause = (error as { cause?: { code?: unknown } }).cause
    const code = typeof cause?.code === 'string' ? cause.code : null
    return code ? `${error.name} (${code})` : error.name
  }
  return 'unknown error'
}

async function postWebhook(url: string, body: unknown, fetchImpl: typeof fetch): Promise<void> {
  const response = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    // A redirect would hand the payload (and a key in the query) to whatever it points at.
    redirect: 'manual',
    signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
  })
  // Drain so the socket is released; the body is not ours to log.
  await response.arrayBuffer().catch(() => undefined)
  if (!response.ok) throw new Error(`webhook answered HTTP ${response.status}`)
}

/** Send one batch to every configured channel. Never throws; channels are independent. */
export async function sendBackupAlerts(alerts: AlertCandidate[], options: SendOptions): Promise<SendResult> {
  const { config } = options
  const result: SendResult = { delivered: false, webhook: 'off', email: 'off' }
  if (alerts.length === 0) return result
  const now = options.now ?? new Date()

  if (config.webhookUrl) {
    try {
      await postWebhook(config.webhookUrl, webhookBody(alerts, config.webhookFormat, now), options.fetchImpl ?? fetch)
      result.webhook = 'ok'
    } catch (error) {
      result.webhook = 'failed'
      const note = error instanceof Error && /^webhook answered HTTP \d+$/.test(error.message) ? error.message : failureNote(error)
      console.error(`[backup-alerts] webhook delivery failed: ${note}`)
    }
  }

  if (config.emailTo.length > 0) {
    const configured = (options.mailConfigured ?? panelMailConfigured)()
    if (!configured) {
      result.email = 'failed'
      console.error('[backup-alerts] email alerts need the platform SMTP account (PLATFORM_SMTP_*)')
    } else {
      const content = emailContent(alerts)
      const mailer = options.mailer ?? sendPanelMail
      try {
        // One message per recipient: a bad address must not stop the others.
        const outcomes = await Promise.allSettled(config.emailTo.map((to) => mailer({ to, ...content })))
        const sent = outcomes.filter((o) => o.status === 'fulfilled').length
        result.email = sent > 0 ? 'ok' : 'failed'
        if (sent < outcomes.length) console.error(`[backup-alerts] email reached ${sent} of ${outcomes.length} recipients`)
      } catch (error) {
        result.email = 'failed'
        console.error(`[backup-alerts] email delivery failed: ${failureNote(error)}`)
      }
    }
  }

  result.delivered = result.webhook === 'ok' || result.email === 'ok'
  return result
}

/** A synthetic alert for the "send a test message" route. */
export function testAlert(): AlertCandidate {
  const at = new Date().toISOString()
  return {
    key: 'test',
    projectId: 'test',
    slug: 'alert-test',
    kind: 'database',
    reason: 'backup_failed',
    error: 'This is a test message from the panel; no backup has failed.',
    lastCompletedAt: null,
    lastAttemptAt: at,
  }
}
