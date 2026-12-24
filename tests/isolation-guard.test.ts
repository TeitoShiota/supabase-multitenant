import { describe, expect, it } from 'vitest'
import { assertThrowawayDatabase } from './isolation/guard'

/** The isolation suite truncates every table: it must refuse anything that is not clearly a throwaway DB. */
describe('isolation suite database guard', () => {
  const ok = 'postgresql://u:p@127.0.0.1:5432/smt_iso'

  it('accepts a database named for the purpose, when DATABASE_URL matches', () => {
    for (const name of ['smt_iso', 'iso', 'smt-isolation', 'isolation_x', 'smt_test', 'test', 'throwaway', 'x_tmp_y']) {
      const url = `postgresql://u:p@h:5432/${name}`
      expect(() => assertThrowawayDatabase(url, url), name).not.toThrow()
    }
  })

  it('refuses when ISOLATION_DATABASE_URL is missing, whatever DATABASE_URL says', () => {
    expect(() => assertThrowawayDatabase(undefined, 'postgresql://u:p@h/smt_iso')).toThrow(/ISOLATION_DATABASE_URL is not set/)
    expect(() => assertThrowawayDatabase('', ok)).toThrow(/not set/)
  })

  it('refuses databases that look real, including names that only contain the word', () => {
    for (const name of ['supabase_multitenant', 'postgres', 'panel', 'prod', 'contest', 'latest', 'isolated', 'isometric', 'attest', '']) {
      const url = `postgresql://u:p@h:5432/${name}`
      expect(() => assertThrowawayDatabase(url, url), name || '(empty)').toThrow(/Refusing/)
    }
  })

  it('refuses a malformed URL without echoing it', () => {
    expect(() => assertThrowawayDatabase('not a url with secret-pw', 'x')).toThrow(/not a valid URL/)
    try {
      assertThrowawayDatabase('postgres://u:secret-pw@h/prod', 'postgres://u:secret-pw@h/prod')
    } catch (e) {
      expect(String(e)).not.toContain('secret-pw')
    }
  })

  it('refuses when the process would connect somewhere else than the URL it names', () => {
    expect(() => assertThrowawayDatabase(ok, 'postgresql://u:p@h:5432/supabase_multitenant')).toThrow(/does not equal/)
    expect(() => assertThrowawayDatabase(ok, undefined)).toThrow(/does not equal/)
  })
})
