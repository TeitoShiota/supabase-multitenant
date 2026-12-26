import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  MAX_ALERTS_PER_MESSAGE,
  alertingConfigured,
  emailContent,
  parseAlertConfig,
  sendBackupAlerts,
  webhookBody,
  type AlertConfig,
} from '../src/lib/backup-alerts'
import type { AlertCandidate } from '../src/lib/backup-status'

const SECRET_URL = 'https://hooks.example.test/api/v1/external/slack_incoming?api_key=KEY-SENTINEL-123&stream=alerts'

function alert(over: Partial<AlertCandidate> = {}): AlertCandidate {
  return {
    key: 'p1:database:backup_failed',
    projectId: 'p1',
    slug: 'acme-1',
    kind: 'database',
    reason: 'backup_failed',
    error: 'pg_dump exit 1',
    lastCompletedAt: '2026-12-25T01:00:00.000Z',
    lastAttemptAt: '2026-12-26T01:00:00.000Z',
    ...over,
  }
}

function config(over: Partial<AlertConfig> = {}): AlertConfig {
  return { webhookUrl: SECRET_URL, webhookFormat: 'json', emailTo: [], repeatMs: 1000, problems: [], ...over }
}

describe('parseAlertConfig', () => {
  it('is off when nothing is set', () => {
    const c = parseAlertConfig({})
    expect(alertingConfigured(c)).toBe(false)
    expect(c.problems).toEqual([])
  })

  it('accepts an https webhook, the text format, recipients and a repeat window', () => {
    const c = parseAlertConfig({
      BACKUP_ALERT_WEBHOOK_URL: SECRET_URL,
      BACKUP_ALERT_WEBHOOK_FORMAT: 'TEXT',
      BACKUP_ALERT_EMAIL_TO: 'a@example.test, b@example.test, a@example.test',
      BACKUP_ALERT_REPEAT_HOURS: '6',
    })
    expect(c.webhookUrl).toBe(SECRET_URL)
    expect(c.webhookFormat).toBe('text')
    expect(c.emailTo).toEqual(['a@example.test', 'b@example.test'])
    expect(c.repeatMs).toBe(6 * 3600_000)
    expect(c.problems).toEqual([])
  })

  it.each([
    'ftp://example.test/hook',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'not a url',
    'https://user:pw@example.test/hook',
    'data:text/plain,hi',
  ])('refuses the webhook %s and does not echo it in the problem text', (url) => {
    const c = parseAlertConfig({ BACKUP_ALERT_WEBHOOK_URL: url })
    expect(c.webhookUrl).toBeNull()
    expect(c.problems).toHaveLength(1)
    expect(c.problems.join(' ')).not.toContain(url)
  })

  it.each(['a@b', 'a b@example.test', 'a@example.test;b@example.test', '<a@example.test>', ',,,', 'a@example.test\nBcc: x@example.test'])(
    'refuses the recipient list %j (header injection, bad shape)',
    (to) => {
      const c = parseAlertConfig({ BACKUP_ALERT_EMAIL_TO: to })
      expect(c.emailTo).toEqual([])
      expect(c.problems).toHaveLength(1)
    }
  )

  it('refuses more recipients than the cap', () => {
    const many = Array.from({ length: 11 }, (_, i) => `u${i}@example.test`).join(',')
    expect(parseAlertConfig({ BACKUP_ALERT_EMAIL_TO: many }).emailTo).toEqual([])
  })

  it.each(['0', '-1', 'abc', 'Infinity', '99999', '1e9'])('falls back to 24 h for BACKUP_ALERT_REPEAT_HOURS=%s', (v) => {
    const c = parseAlertConfig({ BACKUP_ALERT_REPEAT_HOURS: v })
    expect(c.repeatMs).toBe(24 * 3600_000)
    expect(c.problems).toHaveLength(1)
  })

  it('an unknown format falls back to json and is reported', () => {
    const c = parseAlertConfig({ BACKUP_ALERT_WEBHOOK_FORMAT: 'xml' })
    expect(c.webhookFormat).toBe('json')
    expect(c.problems).toHaveLength(1)
  })
})

describe('message bodies', () => {
  it('json: carries the facts and nothing else', () => {
    const body = webhookBody([alert()], 'json', new Date('2026-12-26T12:00:00Z')) as Record<string, unknown>
    expect(body.event).toBe('backup.alert')
    expect(body.total).toBe(1)
    expect(Object.keys((body.alerts as object[])[0]).sort()).toEqual(
      ['error', 'kind', 'lastAttemptAt', 'lastCompletedAt', 'project', 'reason'].sort()
    )
  })

  it('text: a Slack-compatible {text} with the project in a code span', () => {
    const body = webhookBody([alert()], 'text', new Date()) as { text: string }
    expect(Object.keys(body)).toEqual(['text'])
    expect(body.text).toContain('`acme-1`')
    expect(body.text).toContain('backup failed')
  })

  it('text: an error cannot break out of its code span or add a line', () => {
    const body = webhookBody([alert({ error: 'x`\n@**all** [click](http://evil.test)' })], 'text', new Date()) as { text: string }
    const lines = body.text.split('\n')
    expect(lines).toHaveLength(2)
    // the only backticks are the span delimiters we put there ourselves (two spans: slug, error)
    expect((lines[1].match(/`/g) ?? []).length).toBe(4)
  })

  it('caps one message at MAX_ALERTS_PER_MESSAGE and says how many were left out', () => {
    const many = Array.from({ length: MAX_ALERTS_PER_MESSAGE + 7 }, (_, i) => alert({ key: `k${i}`, slug: `p-${i}` }))
    const json = webhookBody(many, 'json', new Date()) as { alerts: unknown[]; truncated: number; total: number }
    expect(json.alerts).toHaveLength(MAX_ALERTS_PER_MESSAGE)
    expect(json.truncated).toBe(7)
    expect(json.total).toBe(MAX_ALERTS_PER_MESSAGE + 7)
    expect((webhookBody(many, 'text', new Date()) as { text: string }).text).toContain('and 7 more')
  })

  it('email: html-escapes the slug and the error, and keeps the subject on one line', () => {
    const c = emailContent([alert({ slug: '<img src=x onerror=1>', error: '"><script>alert(1)</script>\r\nBcc: x@y.z' })])
    expect(c.html).not.toContain('<script>')
    expect(c.html).not.toContain('<img')
    expect(c.subject).not.toMatch(/[\r\n]/)
    expect(c.text).not.toMatch(/\r/)
  })
})

describe('sendBackupAlerts', () => {
  let errors: string[]
  beforeEach(() => {
    errors = []
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => void errors.push(args.join(' ')))
  })
  afterEach(() => vi.restoreAllMocks())

  const ok = () => new Response('ok', { status: 200 })

  it('does nothing for an empty batch', async () => {
    const fetchImpl = vi.fn(async () => ok())
    const r = await sendBackupAlerts([], { config: config(), fetchImpl: fetchImpl as unknown as typeof fetch })
    expect(fetchImpl).not.toHaveBeenCalled()
    expect(r.delivered).toBe(false)
  })

  it('posts JSON once, with a timeout and without following redirects', async () => {
    const fetchImpl = vi.fn(async () => ok())
    const r = await sendBackupAlerts([alert(), alert({ key: 'k2', slug: 'b' })], {
      config: config(),
      fetchImpl: fetchImpl as unknown as typeof fetch,
    })
    expect(r).toEqual({ delivered: true, webhook: 'ok', email: 'off' })
    expect(fetchImpl).toHaveBeenCalledTimes(1)
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe(SECRET_URL)
    expect(init.method).toBe('POST')
    expect(init.redirect).toBe('manual')
    expect(init.signal).toBeInstanceOf(AbortSignal)
    expect(JSON.parse(init.body as string).total).toBe(2)
  })

  it.each([301, 302, 404, 500, 503])('HTTP %s is a failed delivery (a redirect is not followed or trusted)', async (status) => {
    const fetchImpl = vi.fn(async () => new Response('', { status }))
    const r = await sendBackupAlerts([alert()], { config: config(), fetchImpl: fetchImpl as unknown as typeof fetch })
    expect(r.webhook).toBe('failed')
    expect(r.delivered).toBe(false)
  })

  it('a network error and a timeout fail the channel without throwing, and never log the URL or key', async () => {
    for (const failure of [
      Object.assign(new TypeError(`fetch failed for ${SECRET_URL}`), { cause: { code: 'ECONNREFUSED' } }),
      Object.assign(new Error(`aborted ${SECRET_URL}`), { name: 'TimeoutError' }),
    ]) {
      const fetchImpl = vi.fn(async () => {
        throw failure
      })
      const r = await sendBackupAlerts([alert()], { config: config(), fetchImpl: fetchImpl as unknown as typeof fetch })
      expect(r.webhook).toBe('failed')
    }
    const logged = errors.join('\n')
    expect(logged).not.toContain('KEY-SENTINEL-123')
    expect(logged).not.toContain('hooks.example.test')
  })

  it('a failing webhook does not stop the email, and the email counts as delivered', async () => {
    const mailer = vi.fn(async (input: { to: string }) => ({ id: `m-${input.to}` }))
    const fetchImpl = vi.fn(async () => new Response('', { status: 500 }))
    const r = await sendBackupAlerts([alert()], {
      config: config({ emailTo: ['ops@example.test'] }),
      fetchImpl: fetchImpl as unknown as typeof fetch,
      mailer,
      mailConfigured: () => true,
    })
    expect(r).toEqual({ delivered: true, webhook: 'failed', email: 'ok' })
    expect(mailer).toHaveBeenCalledTimes(1)
    expect(mailer.mock.calls[0][0].to).toBe('ops@example.test')
  })

  it('one message per recipient; one bad recipient does not stop the others', async () => {
    const mailer = vi.fn(async ({ to }: { to: string }) => {
      if (to === 'bad@example.test') throw new Error('550 no such user')
      return { id: null }
    })
    const r = await sendBackupAlerts([alert()], {
      config: config({ webhookUrl: null, emailTo: ['bad@example.test', 'good@example.test'] }),
      mailer: mailer as never,
      mailConfigured: () => true,
    })
    expect(mailer).toHaveBeenCalledTimes(2)
    expect(r.email).toBe('ok')
  })

  it('email without a platform SMTP account fails that channel only, with a clear log line', async () => {
    const fetchImpl = vi.fn(async () => ok())
    const r = await sendBackupAlerts([alert()], {
      config: config({ emailTo: ['ops@example.test'] }),
      fetchImpl: fetchImpl as unknown as typeof fetch,
      mailConfigured: () => false,
    })
    expect(r).toEqual({ delivered: true, webhook: 'ok', email: 'failed' })
    expect(errors.join('\n')).toContain('PLATFORM_SMTP_')
  })

  it('every recipient failing is a failed email channel', async () => {
    const r = await sendBackupAlerts([alert()], {
      config: config({ webhookUrl: null, emailTo: ['a@example.test'] }),
      mailer: (async () => {
        throw new Error('smtp down')
      }) as never,
      mailConfigured: () => true,
    })
    expect(r).toEqual({ delivered: false, webhook: 'off', email: 'failed' })
  })
})
