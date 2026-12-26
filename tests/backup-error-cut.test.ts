import { describe, expect, it } from 'vitest'

import { STORED_ERROR_CAP, sanitizeBackupError, storedBackupError } from '../src/lib/backup-status'

/**
 * Class: a text is cut before it is scrubbed. If the cut lands inside a key name or a scheme, the
 * secret after it no longer looks like one. Every shape x every cut offset x both fillers that make
 * the rest of the text collapse when it is shown (blank lines, host paths).
 */
const SECRET = 'S3cretValue9'
const SHAPES: Array<[string, string]> = [
  ['password=', `PGPASSWORD=${SECRET}`],
  ['url creds', `postgres://admin:${SECRET}@db.example.test/x`],
  ['bearer', `Authorization: Bearer ${SECRET}`],
  ['json', `{"password":"${SECRET}"}`],
  ['basic', `Authorization: Basic ${SECRET}`],
  ['token=', `API_TOKEN=${SECRET}`],
]
const FILLERS: Array<[string, (n: number) => string]> = [
  ['blank lines', (n) => '\n'.repeat(n)],
  [
    'host paths',
    (n) => {
      let s = ''
      while (s.length < n) s += ' /var/lib/smt/data/projects/some-slug/volumes/storage/stub/' + 'a'.repeat(60)
      return s.slice(0, n)
    },
  ],
  ['plain text', (n) => 'x'.repeat(n)],
]
const EARLIER = 'pg_dump: lots of earlier output '.repeat(10)

describe('write side: the text is scrubbed, then cut (review R2-F1)', () => {
  for (const [fname, filler] of FILLERS) {
    for (const [name, text] of SHAPES) {
      it(`${name} / ${fname}: no cut offset stores any of the secret`, () => {
        const at = text.indexOf(SECRET)
        for (let cut = 0; cut <= at + SECRET.length; cut++) {
          const tailLen = STORED_ERROR_CAP - (text.length - cut)
          const stored = storedBackupError(EARLIER + text + filler(tailLen))
          expect(stored.length).toBeLessThanOrEqual(STORED_ERROR_CAP)
          expect(stored).not.toContain(SECRET)
          expect(sanitizeBackupError(stored) ?? '').not.toContain(SECRET)
        }
      })
    }
  }

  it('keeps the tail, where the cause is', () => {
    const stored = storedBackupError(`${'a'.repeat(5000)} the real cause`)
    expect(stored.length).toBe(STORED_ERROR_CAP)
    expect(stored.endsWith('the real cause')).toBe(true)
  })

  it('a short text is stored whole (scrubbed)', () => {
    expect(storedBackupError('pg_dump exit 1')).toBe('pg_dump exit 1')
    expect(storedBackupError('PGPASSWORD=hunter2 failed')).not.toContain('hunter2')
  })

  it('empty stays empty, so the caller can fall back to its own message', () => {
    expect(storedBackupError('')).toBe('')
  })
})

describe('read side: a row written by the old cut-then-scrub code does not leak (review R2-F1)', () => {
  for (const [fname, filler] of FILLERS) {
    for (const [name, text] of SHAPES) {
      it(`${name} / ${fname}: an old row cut at any offset shows no secret`, () => {
        const at = text.indexOf(SECRET)
        for (let cut = 1; cut < at; cut++) {
          const tailLen = STORED_ERROR_CAP - (text.length - cut)
          const stored = (EARLIER + text + filler(tailLen)).slice(-STORED_ERROR_CAP) // the old write
          expect(stored.length).toBe(STORED_ERROR_CAP)
          expect(sanitizeBackupError(stored) ?? '').not.toContain(SECRET)
        }
      })
    }
  }

  it('a text under the cap is shown in full (no head dropped)', () => {
    expect(sanitizeBackupError('pg_dump: error: connection refused')).toBe('pg_dump: error: connection refused')
  })
})

describe('R3-F2: the write side has the same input cap as the read side', () => {
  it('a 256 Ki-char word is stored fast, not scrubbed quadratically', () => {
    const started = Date.now()
    const stored = storedBackupError('key'.repeat(86 * 1024))
    expect(Date.now() - started).toBeLessThan(1000)
    expect(stored.length).toBeLessThanOrEqual(STORED_ERROR_CAP)
  })

  it('a text over the cap keeps no part of an unscrubbed secret', () => {
    const stored = storedBackupError(`PGPASSWORD=hunter2hunter2 ${'x'.repeat(100 * 1024)}`)
    expect(stored).not.toContain('hunter2')
    expect(stored.length).toBeLessThanOrEqual(STORED_ERROR_CAP)
  })

  it('a text at the input cap is still scrubbed', () => {
    const stored = storedBackupError(`${'x'.repeat(60 * 1024)} PGPASSWORD=hunter2hunter2`)
    expect(stored).not.toContain('hunter2')
  })
})
