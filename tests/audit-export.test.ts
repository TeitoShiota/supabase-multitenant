import { describe, expect, it } from 'vitest'

import {
  EXPORT_ROW_CAP,
  csvCell,
  exportFilename,
  parseExportQuery,
  toCsv,
  toJsonBody,
} from '@/lib/audit-export'

const q = (s: string) => parseExportQuery(new URLSearchParams(s))
const ok = (s: string) => {
  const r = q(s)
  if (!r.ok) throw new Error(`expected ok, got ${r.error}`)
  return r.value
}

describe('parseExportQuery', () => {
  it('defaults to CSV, everything, newest first', () => {
    expect(ok('')).toEqual({ format: 'csv', from: null, to: null, action: null })
  })

  it('takes only csv or json, in lower case', () => {
    expect(ok('format=json').format).toBe('json')
    for (const bad of ['xml', 'CSV', 'csv ', 'xlsx', '', 'csv,json', '__proto__']) {
      expect(q(`format=${encodeURIComponent(bad)}`).ok).toBe(bad === '' ? true : false)
    }
  })

  it('accepts ISO dates and timestamps for the range, and rejects anything else', () => {
    const v = ok('from=2026-12-01&to=2026-12-31T23:59:59Z')
    expect(v.from?.toISOString()).toBe('2026-12-01T00:00:00.000Z')
    expect(v.to?.toISOString()).toBe('2026-12-31T23:59:59.000Z')
    for (const bad of ['yesterday', '1', '12/01/2026', '2026-02-31', '2026-13-01', '2026-12-01 10:00', '2026-12-01T25:00:00Z', '0', '-1', '2026', 'x'.repeat(500), '2026-12-01;drop']) {
      expect(q(`from=${encodeURIComponent(bad)}`).ok).toBe(false)
      expect(q(`to=${encodeURIComponent(bad)}`).ok).toBe(false)
    }
  })

  // Every date input shape x every way a part can be out of range. A part that is out of range must
  // be refused, never rolled into the next day/month/year.
  it('date input table: real values are taken as written, impossible parts are refused', () => {
    const good: [string, string][] = [
      ['2026-12-01', '2026-12-01T00:00:00.000Z'],
      ['2028-02-29', '2028-02-29T00:00:00.000Z'], // leap year
      ['2000-02-29', '2000-02-29T00:00:00.000Z'], // divisible by 400
      ['2026-12-31T23:59Z', '2026-12-31T23:59:00.000Z'],
      ['2026-12-31T23:59:59.999Z', '2026-12-31T23:59:59.999Z'],
      ['2026-12-01T00:00:00Z', '2026-12-01T00:00:00.000Z'],
      ['2026-12-01T10:00:00+05:30', '2026-12-01T04:30:00.000Z'],
      ['2026-12-01T10:00:00-23:59', '2026-12-02T09:59:00.000Z'],
    ]
    for (const [input, iso] of good) {
      expect(ok(`from=${encodeURIComponent(input)}`).from?.toISOString(), input).toBe(iso)
      expect(ok(`to=${encodeURIComponent(input)}`).to?.toISOString(), input).toBe(iso)
    }
    const bad = [
      // day not in the month, date-only and with a time
      '2026-02-29', '2100-02-29', '2026-02-30', '2026-02-31', '2026-04-31', '2026-06-31', '2026-09-31', '2026-11-31', '2026-12-32',
      '2026-02-31T10:00:00Z', '2026-04-31T00:00Z', '2026-02-29T00:00:00+01:00', '2026-00-10', '2026-12-00', '2026-13-01',
      // hour / minute / second out of range
      '2026-12-01T24:00Z', '2026-12-01T24:00:00Z', '2026-12-01T25:00:00Z', '2026-12-01T10:60Z', '2026-12-01T10:00:60Z',
      // offset out of range
      '2026-12-01T10:00:00+24:00', '2026-12-01T10:00:00+05:60', '2026-12-01T10:00:00-99:99',
    ]
    for (const input of bad) {
      expect(q(`from=${encodeURIComponent(input)}`).ok, `from ${input}`).toBe(false)
      expect(q(`to=${encodeURIComponent(input)}`).ok, `to ${input}`).toBe(false)
    }
  })

  it('refuses a range that ends before it starts, and lets an empty bound mean open', () => {
    expect(q('from=2026-12-02&to=2026-12-01').ok).toBe(false)
    expect(ok('from=&to=').from).toBeNull()
    expect(ok('from=2026-12-01&to=2026-12-01').from).not.toBeNull() // empty window, allowed
  })

  it('allows an action prefix of known-safe characters only', () => {
    expect(ok('action=member.').action).toBe('member.')
    expect(ok('action=account.mfa').action).toBe('account.mfa')
    for (const bad of ['%', 'a b', "x'--", 'a\n', 'a'.repeat(101), '../x', 'a*', 'é']) {
      expect(q(`action=${encodeURIComponent(bad)}`).ok).toBe(false)
    }
  })

  it('uses the first value when a parameter repeats, and ignores unknown parameters', () => {
    expect(ok('format=json&format=csv&organizationId=other&limit=1').format).toBe('json')
  })
})

describe('csvCell', () => {
  it('quotes commas, quotes, CR and LF and doubles quotes', () => {
    expect(csvCell('plain')).toBe('plain')
    expect(csvCell('a,b')).toBe('"a,b"')
    expect(csvCell('say "hi"')).toBe('"say ""hi"""')
    expect(csvCell('l1\nl2')).toBe('"l1\nl2"')
    expect(csvCell('l1\r\nl2')).toBe('"l1\r\nl2"')
  })

  it('neutralises spreadsheet formulas in every cell shape', () => {
    for (const evil of ['=1+1', '+1', '-1', '@SUM(A1)', '\t=1', '\r=1', '=HYPERLINK("http://x","y")', '+cmd|calc!A0']) {
      const cell = csvCell(evil)
      const inner = cell.startsWith('"') ? cell.slice(1, -1) : cell
      expect(inner.startsWith("'")).toBe(true)
    }
  })

  it('leaves ordinary text, empty and null alone', () => {
    expect(csvCell(null)).toBe('')
    expect(csvCell('')).toBe('')
    expect(csvCell('member.invite')).toBe('member.invite')
    expect(csvCell('a=b')).toBe('a=b')
  })
})

const row = (over: Partial<Record<string, unknown>> = {}) => ({
  id: 'a1',
  at: '2026-12-26T10:00:00.000Z',
  action: 'member.invite',
  actor: 'owner@example.com',
  targetType: 'invitation',
  targetId: 'i1',
  metadata: { role: 'admin' },
  ...over,
})

describe('toCsv', () => {
  it('writes a header and one line per entry, CRLF separated, metadata as JSON', () => {
    const csv = toCsv([row()])
    const lines = csv.split('\r\n')
    expect(lines[0]).toBe('id,time,action,actor,target_type,target_id,metadata')
    expect(lines[1]).toBe('a1,2026-12-26T10:00:00.000Z,member.invite,owner@example.com,invitation,i1,"{""role"":""admin""}"')
    expect(csv.endsWith('\r\n')).toBe(true)
  })

  it('is just the header for no entries', () => {
    expect(toCsv([])).toBe('id,time,action,actor,target_type,target_id,metadata\r\n')
  })

  it('cannot be broken out of by hostile values', () => {
    const csv = toCsv([row({ actor: '=cmd|x", "y', targetId: 'a\r\nb,c', metadata: { note: '=1+1\n"x"' } })])
    // header + exactly one record, however many physical lines the quoted newlines make
    expect(csv.split('\r\n"').length).toBeLessThanOrEqual(2)
    expect(csv).toContain("\"'=cmd|x\"\", \"\"y\"")
  })
})

describe('toJsonBody', () => {
  it('wraps entries with the truncation flag', () => {
    expect(JSON.parse(toJsonBody([row()], false))).toEqual({ entries: [row()], truncated: false })
    expect(JSON.parse(toJsonBody([], true))).toEqual({ entries: [], truncated: true })
  })
})

describe('exportFilename', () => {
  it('is built from safe characters only, whatever the org id looks like', () => {
    const f = exportFilename('org_123', 'csv', new Date('2026-12-26T10:00:00Z'))
    expect(f).toBe('audit-org_123-2026-12-26.csv')
    for (const evil of ['a"b', 'a/b', '../x', 'a\r\nSet-Cookie: x', 'é', 'a b']) {
      expect(exportFilename(evil, 'json', new Date('2026-12-26T10:00:00Z'))).toMatch(/^audit-[A-Za-z0-9_-]*-2026-12-26\.json$/)
    }
  })
})

describe('cap', () => {
  it('is a finite number an operator can reason about', () => {
    expect(EXPORT_ROW_CAP).toBeGreaterThan(0)
    expect(EXPORT_ROW_CAP).toBeLessThanOrEqual(50000)
  })
})
