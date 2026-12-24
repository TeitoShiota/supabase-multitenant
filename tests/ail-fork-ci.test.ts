import { readdirSync, readFileSync } from 'node:fs'
import * as path from 'node:path'
import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'

/**
 * AIL fork only. The fork must validate every ail/** and smt/** branch, and must never release,
 * publish an image, bump versions, deploy upstream's site or touch upstream's issue mirror.
 *
 * These tests evaluate each job's real `if:` expression against the GitHub context of the events
 * that can reach the fork. They read every file in .github/workflows, so a workflow that arrives
 * with an upstream sync and is not guarded fails here instead of publishing from the fork.
 */

const FORK = 'some-fork/supabase-multitenant'
const UPSTREAM = 'supabase-multitenant/supabase-multitenant'
const DIR = path.resolve('.github/workflows')

/** Jobs allowed to run in the fork: read-only checks with no secrets. */
const FORK_ALLOWED = new Set(['ci.yml#validate', 'check-labels.yml#check-labels'])

type Ctx = Record<string, unknown>
interface Job {
  if?: string | boolean
  permissions?: string | Record<string, string>
}
interface Workflow {
  on: Record<string, { branches?: string[]; tags?: string[] } | null>
  jobs: Record<string, Job>
}

const workflows: [string, Workflow, string][] = readdirSync(DIR)
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => {
    const text = readFileSync(path.join(DIR, f), 'utf8')
    return [f, load(text) as Workflow, text]
  })

// --- a small evaluator for the GitHub Actions expression subset used in job `if:` ---------------

function tokenize(src: string): string[] {
  const re = /\s*('(?:[^']|'')*'|&&|\|\||==|!=|[()!,.*]|[A-Za-z_][\w-]*|\d+)/y
  const out: string[] = []
  let pos = 0
  while (src.slice(pos).trim()) {
    re.lastIndex = pos
    const m = re.exec(src)
    if (!m) throw new Error(`cannot tokenize at ${pos}: ${src.slice(pos)}`)
    out.push(m[1])
    pos = re.lastIndex
  }
  return out
}

const lower = (v: unknown) => (typeof v === 'string' ? v.toLowerCase() : v)
const truthy = (v: unknown) => !(v === null || v === undefined || v === false || v === 0 || v === '')

function evaluate(expr: string | boolean | undefined, ctx: Ctx): boolean {
  if (expr === undefined) return true
  if (typeof expr === 'boolean') return expr
  const src = expr.trim().replace(/^\$\{\{([\s\S]*)\}\}$/, '$1')
  const t = tokenize(src)
  let i = 0
  const peek = () => t[i]
  const take = (want?: string) => {
    const tok = t[i++]
    if (want && tok !== want) throw new Error(`expected ${want}, got ${tok} in: ${src}`)
    return tok
  }
  const or = (): unknown => {
    let v = and()
    while (peek() === '||') { take(); const r = and(); v = truthy(v) ? v : r }
    return v
  }
  const and = (): unknown => {
    let v = unary()
    while (peek() === '&&') { take(); const r = unary(); v = truthy(v) ? r : v }
    return v
  }
  const unary = (): unknown => (peek() === '!' ? (take(), !truthy(unary())) : cmp())
  const cmp = (): unknown => {
    const l = primary()
    if (peek() === '==' || peek() === '!=') {
      const op = take()
      const eq = lower(l ?? null) === lower(primary() ?? null)
      return op === '==' ? eq : !eq
    }
    return l
  }
  const primary = (): unknown => {
    const tok = take()
    if (tok === '(') { const v = or(); take(')'); return v }
    if (tok.startsWith("'")) return tok.slice(1, -1).replace(/''/g, "'")
    if (/^\d+$/.test(tok)) return Number(tok)
    if (tok === 'true' || tok === 'false') return tok === 'true'
    if (tok === 'null') return null
    if (peek() === '(') {
      take('(')
      const args: unknown[] = []
      while (peek() !== ')') { args.push(or()); if (peek() === ',') take(',') }
      take(')')
      const [a, b] = args.map(lower)
      if (tok === 'startsWith') return typeof a === 'string' && typeof b === 'string' && a.startsWith(b)
      if (tok === 'contains') return Array.isArray(a) ? a.map(lower).includes(b) : String(a ?? '').includes(String(b))
      if (tok === 'success' || tok === 'always') return true
      throw new Error(`unsupported function ${tok}`)
    }
    let v: unknown = ctx[tok]
    while (peek() === '.') {
      take('.')
      const key = take()
      v = key === '*'
        ? v
        : Array.isArray(v) ? v.map((x) => (x as Ctx)?.[key]) : (v as Ctx | undefined)?.[key]
    }
    return v
  }
  const result = or()
  if (i !== t.length) throw new Error(`trailing tokens in: ${src}`)
  return truthy(result)
}

// --- GitHub contexts for the events that can reach the fork --------------------------------------

function push(repository: string, ref: string): Ctx {
  return { github: { repository, repository_owner: repository.split('/')[0], event_name: 'push', ref, base_ref: '', event: {} } }
}
function pr(repository: string, base: string, merged = false, labels: string[] = []): Ctx {
  const pull_request = { merged, labels: labels.map((name) => ({ name })) }
  return { github: { repository, repository_owner: repository.split('/')[0], event_name: 'pull_request', ref: 'refs/pull/1/merge', base_ref: base, event: { pull_request } } }
}
function other(repository: string, event_name: string): Ctx {
  return { github: { repository, repository_owner: repository.split('/')[0], event_name, ref: 'refs/heads/ail/main', base_ref: '', event: {} } }
}

const forkEvents: [string, Ctx][] = [
  ['push ail/main', push(FORK, 'refs/heads/ail/main')],
  ['push smt/w0-1', push(FORK, 'refs/heads/smt/w0-1')],
  ['push main', push(FORK, 'refs/heads/main')],
  ['push master', push(FORK, 'refs/heads/master')],
  ['push dev', push(FORK, 'refs/heads/dev')],
  ['push tag v9.9.9', push(FORK, 'refs/tags/v9.9.9')],
  ['PR into ail/main', pr(FORK, 'ail/main')],
  ['PR merged into main', pr(FORK, 'main', true, ['version:patch'])],
  ['workflow_dispatch', other(FORK, 'workflow_dispatch')],
  ['issues', other(FORK, 'issues')],
  ['schedule', other(FORK, 'schedule')],
]

/** GitHub branch-filter glob: `**` crosses `/`, `*` does not. */
function globMatch(glob: string, name: string): boolean {
  const re = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\u0000/g, '.*')
    .replace(/\?/g, '.')
  return new RegExp(`^${re}$`).test(name)
}

describe('fork CI guards', () => {
  it('runs no job outside the read-only allowlist in the fork, for any event', () => {
    const ran: string[] = []
    for (const [file, wf] of workflows) {
      for (const [id, job] of Object.entries(wf.jobs)) {
        if (FORK_ALLOWED.has(`${file}#${id}`)) continue
        for (const [event, ctx] of forkEvents) {
          if (evaluate(job.if, ctx)) ran.push(`${file}#${id} on ${event}`)
        }
      }
    }
    expect(ran).toEqual([])
  })

  it('keeps the guarded jobs running in the upstream repository (the guard is not a blanket off switch)', () => {
    const cases: [string, Ctx][] = [
      ['release.yml#release', push(UPSTREAM, 'refs/tags/v9.9.9')],
      ['ci.yml#docker', push(UPSTREAM, 'refs/tags/v9.9.9')],
      ['auto-version.yml#bump-version', pr(UPSTREAM, 'main', true, ['version:patch'])],
      ['deploy-site.yml#dispatch', push(UPSTREAM, 'refs/heads/main')],
      ['specs-sync.yml#drift', push(UPSTREAM, 'refs/heads/main')],
    ]
    for (const [key, ctx] of cases) {
      const [file, id] = key.split('#')
      const job = workflows.find(([f]) => f === file)?.[1].jobs[id]
      expect(job, `${key} exists`).toBeDefined()
      expect(evaluate(job?.if, ctx), key).toBe(true)
    }
  })

  it('triggers and runs validate on every ail/** and smt/** push and on PRs into ail/main', () => {
    const ci = workflows.find(([f]) => f === 'ci.yml')?.[1] as Workflow
    const validate = ci.jobs.validate
    for (const branch of ['ail/main', 'ail/release/2027-01', 'smt/w0-1', 'smt/w0-1-hardening', 'smt/a/b']) {
      const pushes = (ci.on.push?.branches ?? []).some((g) => globMatch(g, branch))
      expect(pushes, `push trigger matches ${branch}`).toBe(true)
      expect(evaluate(validate.if, push(FORK, `refs/heads/${branch}`)), `validate runs on ${branch}`).toBe(true)
    }
    expect((ci.on.pull_request?.branches ?? []).some((g) => globMatch(g, 'ail/main'))).toBe(true)
    expect(evaluate(validate.if, pr(FORK, 'ail/main'))).toBe(true)
  })

  it('keeps the jobs allowed in the fork read-only and free of secrets', () => {
    for (const key of FORK_ALLOWED) {
      const [file, id] = key.split('#')
      const entry = workflows.find(([f]) => f === file)
      const job = entry?.[1].jobs[id]
      expect(job, `${key} exists`).toBeDefined()
      const perms = job?.permissions
      const writes = typeof perms === 'string' ? /write/.test(perms) : Object.values(perms ?? {}).some((p) => p === 'write')
      expect(writes, `${key} has write permissions`).toBe(false)
      expect(JSON.stringify(job), `${key} reads secrets`).not.toMatch(/secrets\./)
    }
  })
})
