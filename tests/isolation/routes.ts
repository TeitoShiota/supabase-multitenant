/// <reference types="vite/client" />
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { NextRequest } from 'next/server'
import { shellCalls } from './harness'

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const
type Method = (typeof METHODS)[number]

// Vite resolves this at transform time; keys look like `/src/app/api/account/route.ts`.
const loaders = import.meta.glob('/src/app/**/route.{ts,tsx,js,jsx,mjs,cjs}') as Record<string, () => Promise<Record<string, unknown>>>

export interface RouteRef {
  /** `METHOD api/projects/[id]` (no leading slash, no trailing `/route.ts`). */
  key: string
  method: Method
  template: string
  file: string
}

/** Every exported HTTP handler under src/app, discovered from the code, not from a list we maintain. */
export async function discoverRoutes(): Promise<RouteRef[]> {
  const out: RouteRef[] = []
  for (const [file, load] of Object.entries(loaders)) {
    const mod = await load()
    const template = file.replace(/^\/src\/app\//, '').replace(/\/route\.(?:[cm]?[jt]sx?)$/, '')
    for (const method of METHODS) {
      if (typeof mod[method] === 'function') out.push({ key: `${method} ${template}`, method, template, file })
    }
  }
  return out.sort((a, b) => a.key.localeCompare(b.key))
}

export function routeSource(file: string): string {
  return readFileSync(path.join(process.cwd(), file), 'utf8')
}

export interface Probe {
  status: number
  text: string
  location: string | null
  /** Shell / Docker / network calls the handler attempted while answering. */
  effects: string[]
  threw: string | null
}

type Params = Record<string, string | string[]>

export function urlFor(template: string, params: Params = {}): string {
  return (
    '/' +
    template
      .replace(/\[\[\.\.\.(\w+)\]\]/g, (_m, name) => [params[name] ?? []].flat().map(encodeURIComponent).join('/'))
      .replace(/\[\.\.\.(\w+)\]/g, (_m, name) => [params[name] ?? ['x']].flat().map(encodeURIComponent).join('/'))
      .replace(/\[(\w+)\]/g, (_m, name) => encodeURIComponent(String(params[name] ?? 'x')))
      .replace(/\/+$/, '')
  )
}

export interface CallInit {
  params?: Params
  query?: string
  body?: unknown
  rawBody?: string
  headers?: Record<string, string>
  cookie?: string
}

/** Calls the real handler exactly as Next.js would, with a hard timeout so a hung handler fails loudly. */
export async function invoke(ref: RouteRef, init: CallInit, request: (path: string, init: object) => NextRequest) {
  const mod = (await loaders[ref.file]()) as Record<string, (r: NextRequest, c: { params: Promise<Params> }) => Promise<Response>>
  const before = shellCalls().length
  const rq = request(urlFor(ref.template, init.params) + (init.query ? `?${init.query}` : ''), {
    method: ref.method,
    body: init.body,
    rawBody: init.rawBody,
    headers: init.headers,
  })
  let status = 0
  let text = ''
  let location: string | null = null
  let threw: string | null = null
  try {
    const res = await Promise.race([
      mod[ref.method](rq, { params: Promise.resolve(init.params ?? {}) }),
      new Promise<never>((_, rej) => setTimeout(() => rej(new Error('handler did not answer within 8s')), 8000)),
    ])
    status = res.status
    location = res.headers.get('location')
    text = await res.text().catch(() => '')
  } catch (error) {
    threw = error instanceof Error ? error.message : String(error)
  }
  return { status, text, location, threw, effects: shellCalls().slice(before) } satisfies Probe
}
