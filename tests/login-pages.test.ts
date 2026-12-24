import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const read = (p: string) => readFileSync(join(__dirname, '..', p), 'utf8')
/** The <Input .../> element carrying id="<id>" */
const field = (src: string, id: string) => {
  const m = new RegExp(`<(?:Input|input)\\b[^>]*?\\bid="${id}"[\\s\\S]*?/>`).exec(src)
  expect(m, `field #${id}`).not.toBeNull()
  return m![0]
}

describe('login page', () => {
  const src = read('src/app/auth/login/page.tsx')
  it('tells password managers which field is which', () => {
    expect(field(src, 'email')).toMatch(/autoComplete="(username|email)"/)
    expect(field(src, 'password')).toMatch(/autoComplete="current-password"/)
  })
  it('shows a lockout message instead of "Invalid email or password"', () => {
    expect(src).toMatch(/too_many_attempts/)
    expect(src).toMatch(/Too many (sign-in )?attempts/i)
  })
})

describe('register page', () => {
  const src = read('src/app/auth/register/page.tsx')
  it('marks both password fields as new-password and the email as an email', () => {
    expect(field(src, 'password')).toMatch(/autoComplete="new-password"/)
    expect(field(src, 'confirmPassword')).toMatch(/autoComplete="new-password"/)
    expect(field(src, 'email')).toMatch(/autoComplete="(email|username)"/)
  })
  it('checks the same policy as the server (8 chars, 72 bytes), not the old 6', () => {
    expect(src).not.toMatch(/length < 6/)
    expect(src).toMatch(/validateNewPassword/)
    expect(src).toMatch(/@\/lib\/password-policy/)
  })
})
