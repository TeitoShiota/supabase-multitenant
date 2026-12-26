import type { AuditEntryView } from '@/lib/audit-view'

/**
 * Audit-log export: CSV or JSON of one organization's trail for an auditor.
 *
 * Pure helpers (parsing, encoding, file naming); the route owns authorization and the query.
 * Entries are the same redacted view the viewer shows (`toAuditView`), so the export can never say
 * more than the screen does.
 */

/** Most entries one export returns. The response says so when it cut the list short. */
export const EXPORT_ROW_CAP = 10000

export type ExportFormat = 'csv' | 'json'

export interface ExportQuery {
  format: ExportFormat
  /** Inclusive lower bound on the entry time. */
  from: Date | null
  /** Exclusive upper bound on the entry time. */
  to: Date | null
  /** Action prefix, e.g. `member.` or `project.` (account-level events such as `account.mfa.*` have no organization and are never in an org export). */
  action: string | null
}

export type ExportQueryResult = { ok: true; value: ExportQuery } | { ok: false; error: string }

// Only shapes we mean to accept: a calendar date, or a full UTC timestamp. No locale parsing.
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/
// An allowlist of what audit action names are made of, not a list of bad characters.
const ACTION_PREFIX = /^[a-z0-9][a-z0-9._:-]{0,99}$/

// Every part of a timestamp is checked on its own: `new Date()` rolls Feb 31 over to Mar 3 and reads
// hour 24 as the next day, and a silently shifted range is worse than a refusal in an audit export.
const PARTS = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(?:Z|[+-](\d{2}):(\d{2})))?$/

function isRealCalendarInput(raw: string): boolean {
  const m = PARTS.exec(raw)
  if (!m) return false
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])]
  const day = new Date(Date.UTC(y, mo - 1, d))
  day.setUTCFullYear(y) // years 0-99 map to 1900+ in the constructor
  if (day.getUTCFullYear() !== y || day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d) return false
  if (m[4] !== undefined) {
    if (Number(m[4]) > 23 || Number(m[5]) > 59) return false
    if (m[6] !== undefined && Number(m[6]) > 59) return false
    if (m[7] !== undefined && (Number(m[7]) > 23 || Number(m[8]) > 59)) return false
  }
  return true
}

function parseBound(raw: string | null, name: string): { ok: true; value: Date | null } | { ok: false; error: string } {
  if (raw === null || raw === '') return { ok: true, value: null }
  if (raw.length > 40 || !(DATE_ONLY.test(raw) || TIMESTAMP.test(raw))) {
    return { ok: false, error: `\`${name}\` must be an ISO date (2026-12-01) or timestamp (2026-12-01T10:00:00Z)` }
  }
  if (!isRealCalendarInput(raw)) return { ok: false, error: `\`${name}\` is not a real date` }
  const date = new Date(DATE_ONLY.test(raw) ? `${raw}T00:00:00.000Z` : raw)
  if (Number.isNaN(date.getTime())) return { ok: false, error: `\`${name}\` is not a real date` }
  return { ok: true, value: date }
}

export function parseExportQuery(params: URLSearchParams): ExportQueryResult {
  const formatRaw = params.get('format')
  const format = formatRaw === null || formatRaw === '' ? 'csv' : formatRaw
  if (format !== 'csv' && format !== 'json') return { ok: false, error: '`format` must be csv or json' }

  const from = parseBound(params.get('from'), 'from')
  if (!from.ok) return from
  const to = parseBound(params.get('to'), 'to')
  if (!to.ok) return to
  if (from.value && to.value && to.value < from.value) {
    return { ok: false, error: '`to` must not be before `from`' }
  }

  const actionRaw = params.get('action')
  let action: string | null = null
  if (actionRaw !== null && actionRaw !== '') {
    if (!ACTION_PREFIX.test(actionRaw)) return { ok: false, error: '`action` is not a valid action prefix' }
    action = actionRaw
  }
  return { ok: true, value: { format, from: from.value, to: to.value, action } }
}

/**
 * One CSV cell. Quotes when needed, and prefixes a leading `= + - @ TAB CR` with an apostrophe so a
 * spreadsheet shows it as text instead of running it as a formula (CSV injection).
 */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return ''
  let text = typeof value === 'string' ? value : JSON.stringify(value)
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

const CSV_HEADER = ['id', 'time', 'action', 'actor', 'target_type', 'target_id', 'metadata']

export function toCsv(entries: AuditEntryView[]): string {
  const lines = [CSV_HEADER.join(',')]
  for (const e of entries) {
    lines.push(
      [e.id, e.at, e.action, e.actor, e.targetType, e.targetId, e.metadata === null ? null : JSON.stringify(e.metadata)]
        .map(csvCell)
        .join(','),
    )
  }
  return `${lines.join('\r\n')}\r\n`
}

export function toJsonBody(entries: AuditEntryView[], truncated: boolean): string {
  return JSON.stringify({ entries, truncated })
}

/** `audit-<org>-<yyyy-mm-dd>.<ext>`; the org part is reduced to `[A-Za-z0-9_-]` for the header. */
export function exportFilename(organizationId: string, format: ExportFormat, now: Date): string {
  const safe = organizationId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64)
  return `audit-${safe}-${now.toISOString().slice(0, 10)}.${format}`
}
