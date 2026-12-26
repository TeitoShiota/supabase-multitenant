import { randomUUID } from 'node:crypto'
import { NextRequest } from 'next/server'

interface IsoState {
  user: null | { id: string; email: string; role: string }
  stale: boolean
  shell: string[]
}
const state = (globalThis as unknown as { __iso: IsoState }).__iso

/** Who is signed in for the next request. `null` = nobody. `stale`: the session outlived the account being disabled. */
export function signInAs(user: { id: string; email: string; role: string } | null, opts: { stale?: boolean } = {}) {
  state.user = user
  state.stale = opts.stale ?? false
}

/** Every shell/Docker call a handler attempted since the last reset. A denied request leaves it empty. */
export const shellCalls = () => [...state.shell]
export const resetCalls = () => {
  state.shell.length = 0
}

type Init = { method?: string; body?: unknown; headers?: Record<string, string>; rawBody?: string }

/** A request as a browser would send it: the session cookie is present whenever a session is. */
export function req(path: string, init: Init = {}): NextRequest {
  const headers: Record<string, string> = { ...(init.headers ?? {}) }
  if (state.user) headers.cookie = 'smbt-session=test'
  let body: string | undefined = init.rawBody
  if (body === undefined && init.body !== undefined) {
    body = JSON.stringify(init.body)
    headers['content-type'] = 'application/json'
  }
  return new NextRequest(`https://panel.test${path}`, { method: init.method ?? 'GET', headers, body })
}

export const uid = () => randomUUID()
