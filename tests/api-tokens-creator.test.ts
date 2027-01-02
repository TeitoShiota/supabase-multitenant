import { beforeEach, describe, expect, it, vi } from 'vitest'

const prisma = vi.hoisted(() => ({
  apiToken: { findUnique: vi.fn(), update: vi.fn() },
  user: { findUnique: vi.fn() },
}))
vi.mock('@/lib/db', () => ({ prisma }))

import { ApiTokenError, hashApiToken, mintApiToken, resolvePlatformActor } from '../src/lib/api-tokens'

/**
 * A token acts with its creator's CURRENT authority. Every way that authority can end must end the
 * token too: one test per cell of this table (creator state x outcome).
 */
const minted = mintApiToken()
const request = () => new Request('https://panel.test/api/tokens', { headers: { authorization: `Bearer ${minted.token}` } })
const record = { id: 't1', tokenHash: hashApiToken(minted.token), name: 'n', scope: 'admin', createdById: 'u1', revokedAt: null, expiresAt: null }

describe('resolvePlatformActor: a token outlives neither its creator nor the creator\'s authority', () => {
  beforeEach(() => {
    prisma.apiToken.findUnique.mockReset().mockResolvedValue(record)
    prisma.apiToken.update.mockReset().mockResolvedValue({})
    prisma.user.findUnique.mockReset()
  })

  const cases: Array<[string, unknown, number | 'ok']> = [
    ['active system administrator', { id: 'u1', email: 'a@x', role: 'admin', disabled: false }, 'ok'],
    ['active panel owner', { id: 'u1', email: 'a@x', role: 'owner', disabled: false }, 'ok'],
    ['disabled system administrator', { id: 'u1', email: 'a@x', role: 'admin', disabled: true }, 403],
    ['disabled panel owner', { id: 'u1', email: 'a@x', role: 'owner', disabled: true }, 403],
    ['demoted to member', { id: 'u1', email: 'a@x', role: 'member', disabled: false }, 403],
    ['demoted and disabled', { id: 'u1', email: 'a@x', role: 'member', disabled: true }, 403],
    ['deleted', null, 403],
  ]
  it('a project-scoped token is never a platform credential, even when its creator is a system administrator', async () => {
    prisma.apiToken.findUnique.mockResolvedValue({ ...record, projectId: 'p1', scope: 'write' })
    prisma.user.findUnique.mockResolvedValue({ id: 'u1', email: 'a@x', role: 'admin', disabled: false })
    const error = await resolvePlatformActor(request()).catch((e) => e)
    expect(error).toBeInstanceOf(ApiTokenError)
    expect((error as ApiTokenError).status).toBe(403)
    expect(prisma.apiToken.update).not.toHaveBeenCalled()
  })

  for (const [state, creator, outcome] of cases) {
    it(`creator ${state}: ${outcome === 'ok' ? 'accepted' : 'refused with 403'}`, async () => {
      prisma.user.findUnique.mockResolvedValue(creator)
      if (outcome === 'ok') {
        await expect(resolvePlatformActor(request())).resolves.toMatchObject({ kind: 'token', userId: 'u1' })
        expect(prisma.apiToken.update).toHaveBeenCalled()
      } else {
        const error = await resolvePlatformActor(request()).catch((e) => e)
        expect(error).toBeInstanceOf(ApiTokenError)
        expect((error as ApiTokenError).status).toBe(outcome)
        // A refused token does not even get its last-used stamp refreshed.
        expect(prisma.apiToken.update).not.toHaveBeenCalled()
      }
    })
  }
})
