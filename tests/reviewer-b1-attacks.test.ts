import { describe, expect, it, vi } from 'vitest'

import { parseExportQuery, toCsv } from '@/lib/audit-export'
import { checkSecondFactor } from '@/lib/credentials-login'
import { mfaState, requiresSecondFactor } from '@/lib/mfa-state'
import { decideOAuthSignIn, oauthSignInNeedsMfa, type OAuthMfaLookup } from '@/lib/oauth-mfa'
import {
  deriveKey,
  encryptSecret,
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCode,
  normalizeRecoveryCode,
  totpAt,
} from '@/lib/panel-totp'

// Reviewer attacks for panel MFA and the audit export (#135). Each test names the attack it repeats.

const key = deriveKey('throwaway-reviewer-secret')!

function account(codes: string[], k = key) {
  const secret = generateSecret()
  return {
    secret,
    user: {
      id: 'u1',
      totpSecret: encryptSecret(secret, k),
      totpLastStep: null,
      totpRecoveryHashes: codes.map((c) => hashRecoveryCode(c, k)),
    },
  }
}

function deps(k: Buffer | null = key) {
  return { key: k, claimStep: vi.fn(async () => true), consumeRecovery: vi.fn(async () => true) }
}

describe('reviewer attacks: panel MFA (#135)', () => {
  it('after an AUTH_SECRET rotation neither the TOTP code nor a recovery code passes, and nothing is spent', async () => {
    const codes = generateRecoveryCodes()
    const { secret, user } = account(codes, deriveKey('before-rotation')!)
    const d = deps(deriveKey('after-rotation'))
    const now = new Date('2026-12-26T10:00:15Z')
    expect(await checkSecondFactor(user, totpAt(secret, now.getTime()), now, d)).toBe(false)
    expect(await checkSecondFactor(user, codes[0], now, d)).toBe(false)
    expect(d.claimStep).not.toHaveBeenCalled()
    expect(d.consumeRecovery).not.toHaveBeenCalled()
  })

  it('look-alike recovery codes are refused before any write: unicode, null byte, padding, en dash, another account', async () => {
    const codes = generateRecoveryCodes()
    const { user } = account(codes)
    const other = generateRecoveryCodes().find((c) => !codes.includes(c))!
    const c = codes[0]
    const fullwidth = [...c].map((ch) => (ch === '-' ? ch : String.fromCharCode(ch.charCodeAt(0) + 0xfee0))).join('')
    const attempts = [
      fullwidth,
      `${c}\u0000`,
      `${c.slice(0, 5)}\u2013${c.slice(6)}`,
      `${c}${' '.repeat(60)}`,
      c.replace('-', '\u200b'),
      other,
      ['x'],
      { toString: () => c },
    ]
    for (const given of attempts) {
      const d = deps()
      expect(await checkSecondFactor(user, given, new Date(), d), JSON.stringify(given)).toBe(false)
      expect(d.consumeRecovery).not.toHaveBeenCalled()
    }
    // control: the real code, typed with odd case and spacing, does pass
    const d = deps()
    expect(await checkSecondFactor(user, ` ${c.toUpperCase().replace('-', ' - ')} `, new Date(), d)).toBe(true)
    expect(d.consumeRecovery).toHaveBeenCalledTimes(1)
    expect(normalizeRecoveryCode(fullwidth)).toBeNull()
  })

  it('MFA state: an empty-string secret never turns an enabled account into "no second factor"', () => {
    expect(mfaState({ totpEnabledAt: new Date(), totpSecret: '' })).toBe('inconsistent')
    expect(requiresSecondFactor({ totpEnabledAt: new Date(), totpSecret: '' })).toBe(true)
    expect(requiresSecondFactor({ totpEnabledAt: new Date('not a date'), totpSecret: null })).toBe(true)
    expect(requiresSecondFactor({ totpEnabledAt: null, totpSecret: '' })).toBe(false)
  })

  it('OAuth: a refused identity never triggers the MFA lookup, even one that would throw', async () => {
    for (const code of ['no_email', 'email_unverified', 'invite_only', 'provider_unverified']) {
      const needsMfa = vi.fn(async () => {
        throw new Error('must not run')
      })
      expect(await decideOAuthSignIn({ allow: false, code } as never, needsMfa)).toEqual({ allow: false, code })
      expect(needsMfa).not.toHaveBeenCalled()
    }
  })

  it('OAuth: an MFA account reached only through a linked identity with another email is still refused', async () => {
    const victim = { id: 'victim', totpEnabledAt: new Date(), totpSecret: 'v1.a.b.c' }
    const db: OAuthMfaLookup = {
      byEmail: async () => null,
      byId: async () => null,
      byLink: async (provider, providerAccountId) =>
        provider === 'github' && providerAccountId === '42' ? victim : null,
    }
    expect(
      await oauthSignInNeedsMfa(db, { provider: 'github', providerAccountId: '42', email: 'new-address@example.com' } as never),
    ).toBe(true)
    expect(
      await oauthSignInNeedsMfa(db, { provider: 'github', providerAccountId: '43', email: 'new-address@example.com' } as never),
    ).toBe(false)
  })
})

describe('reviewer attacks: audit export bounds and cells', () => {
  it('offsets resolve to the right instant without rolling the calendar', () => {
    const cases: [string, string][] = [
      ['2026-12-01T00:30+01:00', '2026-11-30T23:30:00.000Z'],
      ['2026-03-01T00:30+01:00', '2026-02-28T23:30:00.000Z'],
      ['2024-02-29T23:59:59-00:30', '2024-03-01T00:29:59.000Z'],
      ['2026-12-01', '2026-12-01T00:00:00.000Z'],
    ]
    for (const [input, iso] of cases) {
      const r = parseExportQuery(new URLSearchParams({ from: input }))
      expect(r.ok, input).toBe(true)
      if (r.ok) expect(r.value.from?.toISOString(), input).toBe(iso)
    }
    for (const bad of ['+002026-12-01', '-000001-01-01', '2026-12-01T10:00:00Z ', '2026-12-01T10:00:00z', '２026-12-01', '2026-12-01T10:00:00+0100']) {
      expect(parseExportQuery(new URLSearchParams({ from: bad })).ok, bad).toBe(false)
    }
  })

  it('CSV: every formula-start character in every text column is neutralised, and cells stay one row each', () => {
    const hostile = ['=1+1', '+cmd', '-2+3', '@SUM(A1)', '\t=x', '\r=x', 'a"b,c\r\nd']
    const csv = toCsv(
      hostile.map((h, i) => ({ id: `e${i}`, at: '2026-12-26T10:00:00.000Z', action: h, actor: h, targetType: h, targetId: h, metadata: { note: h } })),
    )
    const body = csv.replace(/^\uFEFF/, '')
    const dataLines = body.split('\r\n').filter(Boolean)
    expect(dataLines.length).toBeGreaterThan(hostile.length) // header + rows (one row may hold a quoted CRLF)
    for (const cell of body.split(/,|\r\n/)) {
      const bare = cell.replace(/^"/, '')
      expect(/^[=+\-@\t\r]/.test(bare), JSON.stringify(cell)).toBe(false)
    }
  })
})
