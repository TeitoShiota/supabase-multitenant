import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const read = (p: string) => readFileSync(join(__dirname, '..', p), 'utf8')

describe('login throttle: schema, roles and CI wiring', () => {
  // The raw SQL binds JS Dates as timestamptz; a `timestamp` (no zone) column is converted with the
  // session TimeZone, which silently breaks the lock outside UTC.
  it('stores the window and lock as timestamptz', () => {
    const m = /model LoginThrottle \{([\s\S]*?)\n\}/.exec(read('prisma/schema.prisma'))!
    expect(m[1]).toMatch(/windowStart\s+DateTime\s+@map\("window_start"\)\s+@db\.Timestamptz\(3\)/)
    expect(m[1]).toMatch(/lockedUntil\s+DateTime\?\s+@map\("locked_until"\)\s+@db\.Timestamptz\(3\)/)
  })

  it('auth boundary: sign-in role may use login_throttles, the request role may not', () => {
    const sql = read('prisma/rls/2026-09-26-auth-boundary.sql')
    const grant = /grant select, insert, update, delete on([\s\S]*?)to smbt_auth;/.exec(sql)
    expect(grant, 'smbt_auth grant list').not.toBeNull()
    expect(grant![1]).toMatch(/\blogin_throttles\b/)
    expect(sql).toMatch(/revoke all on [^;]*\blogin_throttles\b[^;]*from smbt_app;/)
  })

  it('verify-auth-boundary.py checks both sides', () => {
    const py = read('prisma/rls/verify-auth-boundary.py')
    expect(py).toMatch(/rows\('smbt_auth', 'login_throttles'\)/)
    expect(py).toMatch(/'login_throttles'[^)]*\)\s*:\s*\n\s*check\(f'smbt_app CANNOT read/)
  })

  it('CI runs the real-database tests: postgres service, schema push, TEST_DATABASE_URL', () => {
    const ci = read('.github/workflows/ci.yml')
    expect(ci).toMatch(/services:\s*\n\s+postgres:/)
    expect(ci).toMatch(/prisma db push/)
    expect(ci).toMatch(/TEST_DATABASE_URL: postgresql:\/\//)
  })

  it('.env.example documents LOGIN_TRUSTED_PROXY_HOPS and the direct-access caveat', () => {
    const env = read('.env.example')
    expect(env).toMatch(/LOGIN_TRUSTED_PROXY_HOPS/)
    expect(env).toMatch(/directly/)
  })
})
