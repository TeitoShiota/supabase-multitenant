import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

/**
 * The AI relay must not be an oracle: a caller without the project's token learns nothing about the
 * project, whether it exists or has AI configured. The isolation suite found it answering 409
 * ("No AI provider is configured") to a stranger before it checked the token.
 */
const settings = vi.hoisted(() => ({
  value: { provider: '', apiKey: '', baseUrl: '', model: '', token: '' } as Record<string, string>,
}))
vi.mock('@/lib/ai-settings', () => ({ readAiSettings: async () => settings.value }))

import { POST } from '@/app/api/ai/[projectId]/v1/[...path]/route'

const call = (authorization?: string) =>
  POST(
    new NextRequest('http://panel.test/api/ai/p1/v1/responses', {
      method: 'POST',
      headers: authorization ? { authorization } : {},
      body: '{}',
    }),
    { params: Promise.resolve({ projectId: 'p1', path: ['responses'] }) }
  )

const fetchSpy = vi.fn()
beforeEach(() => {
  fetchSpy.mockReset()
  vi.stubGlobal('fetch', fetchSpy)
})

describe('AI relay answers a caller without the project token the same way for every project', () => {
  const states: Array<[string, Record<string, string>]> = [
    ['no AI configured at all', { provider: '', apiKey: '', baseUrl: '', model: '', token: '' }],
    ['a token but no provider key', { provider: 'openai', apiKey: '', baseUrl: '', model: 'm', token: 'tok-secret-1' }],
    ['fully configured', { provider: 'openai', apiKey: 'sk-x', baseUrl: '', model: 'm', token: 'tok-secret-1' }],
  ]
  for (const [name, state] of states) {
    for (const [who, header] of [
      ['a wrong token', 'Bearer not-the-token'],
      ['a token of the wrong length', 'Bearer x'],
      ['an empty-ish scheme', 'Bearer   z'],
    ] as const) {
      it(`${name}: ${who} gets 401 "Invalid API key", never a hint about the configuration`, async () => {
        settings.value = state
        const res = await call(header)
        expect(res.status).toBe(401)
        expect(JSON.stringify(await res.json())).toBe('{"error":{"message":"Invalid API key"}}')
        expect(fetchSpy).not.toHaveBeenCalled()
      })
    }
  }

  it('a missing header is still 401 (before any lookup)', async () => {
    settings.value = states[0][1]
    expect((await call()).status).toBe(401)
  })

  it('an empty stored token never matches an empty presented token', async () => {
    settings.value = states[0][1]
    expect((await call('Bearer ')).status).toBe(401)
  })

  it('the right token on a project with no provider key still learns why (409)', async () => {
    settings.value = states[1][1]
    const res = await call('Bearer tok-secret-1')
    expect(res.status).toBe(409)
    expect(fetchSpy).not.toHaveBeenCalled()
  })
})
