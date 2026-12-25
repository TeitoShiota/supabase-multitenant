import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

describe('control-plane schema', () => {
  const schema = readFileSync(join(__dirname, '..', 'prisma/schema.prisma'), 'utf8')
  it('has a login_throttles table keyed by the hashed identifier', () => {
    const m = /model LoginThrottle \{([\s\S]*?)\n\}/.exec(schema)
    expect(m).not.toBeNull()
    expect(m![1]).toMatch(/key\s+String\s+@id/)
    expect(m![1]).toMatch(/attempts\s+Int/)
    expect(m![1]).toMatch(/windowStart\s+DateTime/)
    expect(m![1]).toMatch(/lockedUntil\s+DateTime\?/)
    expect(m![1]).toMatch(/@@index\(\[windowStart\]\)/)
    expect(m![1]).toMatch(/@@map\("login_throttles"\)/)
  })
  it('is applied at start-up by the same `prisma db push` that creates every other table', () => {
    const entry = readFileSync(join(__dirname, '..', 'scripts/docker-entrypoint.sh'), 'utf8')
    expect(entry).toMatch(/prisma db push/)
  })
})
