/**
 * Security Advisor: a read-only lint of one project's `public` schema.
 *
 * Supabase serves every table in `public` over PostgREST to the `anon` and `authenticated` roles,
 * so a table without row level security (RLS), or a policy that is true for every row, is readable
 * or writable by anyone holding the project's public key. This is the part of Supabase Cloud's
 * "Security Advisor" that matters most for a multi-tenant host, and it only reads the catalogs.
 *
 * Shape: `ADVISOR_QUERY` returns one JSON document from `pg_catalog`; `parseAdvisorOutput` refuses
 * anything but that document; `analyze` is a pure function from it to findings. Nothing here writes
 * to a tenant, and the remediation text is shown to a person, never executed by the panel.
 */
import { dbContainerName, tenantDatabaseName } from './backup'
import { runWithStdin } from './exec-stdin'

export type Level = 'error' | 'warn' | 'info'
export type Rule = 'rls_disabled' | 'policy_without_rls' | 'rls_enabled_no_policy' | 'policy_always_true'

export interface RawTable {
  name: string
  rls: boolean
  forced: boolean
  /** Which of `anon`, `authenticated`, `public` hold any privilege on the table. */
  exposedTo: string[]
}

export interface RawPolicy {
  table: string
  name: string
  permissive: boolean
  /** `pg_policy.polcmd`: r select, a insert, w update, d delete, * all. */
  command: 'r' | 'a' | 'w' | 'd' | '*'
  /** Role names, or `public` for "everyone". */
  roles: string[]
  using: string | null
  check: string | null
}

export interface Finding {
  level: Level
  rule: Rule
  table: string
  policy: string | null
  message: string
  /** SQL a person can run to fix it, or null when there is no safe one-liner. */
  remediation: string | null
}

export interface AdvisorReport {
  checkedAt: string
  summary: { tables: number; error: number; warn: number; info: number }
  findings: Finding[]
  /** True when the schema was larger than the limits and the tail was not looked at. */
  truncated: boolean
}

export const MAX_TABLES = 5000
export const MAX_POLICIES = 20000
const EXPOSED_ROLES = ['anon', 'authenticated', 'public']

/** The panel could not read the project's database (stopped, paused, container gone, timeout). */
export class AdvisorUnavailableError extends Error {
  constructor() {
    super('The project database is not reachable')
    this.name = 'AdvisorUnavailableError'
  }
}

/* ------------------------------------------------------------------------------------------------
 * "Is this expression true for every row?"
 *
 * `pg_get_expr` prints a policy's USING / WITH CHECK in a normalised form. The class to catch is
 * not the literal `true` but any expression whose value does not depend on the row: `true`,
 * `(true)`, `'t'::boolean`, `1 = 1`, `x OR true`, `NOT false`. So the text is parsed (quotes,
 * parentheses, AND/OR/NOT) and evaluated with three values: T, F and U (unknown: depends on data).
 * Only a result of T counts. Anything the parser does not understand is U, never T, so a false
 * alarm needs a real constant and an unreadable policy is never reported as open.
 * ---------------------------------------------------------------------------------------------- */

type Tok = { t: 'lp' | 'rp' | 'str' | 'qid' | 'word' | 'num' | 'op'; v: string }
type Tri = 'T' | 'F' | 'U'

const MAX_DEPTH = 200

function tokenize(src: string): Tok[] | null {
  const out: Tok[] = []
  let i = 0
  const n = src.length
  while (i < n) {
    const c = src[i]
    if (/\s/.test(c)) {
      i++
    } else if (c === '(') {
      out.push({ t: 'lp', v: c })
      i++
    } else if (c === ')') {
      out.push({ t: 'rp', v: c })
      i++
    } else if (c === "'" || c === '"') {
      let j = i + 1
      let closed = false
      while (j < n) {
        if (src[j] === c) {
          if (src[j + 1] === c) {
            j += 2
            continue
          }
          closed = true
          break
        }
        j++
      }
      if (!closed) return null
      out.push({ t: c === "'" ? 'str' : 'qid', v: src.slice(i + 1, j).replace(c === "'" ? /''/g : /""/g, c) })
      i = j + 1
    } else if (/[0-9]/.test(c)) {
      let j = i
      while (j < n && /[0-9.]/.test(src[j])) j++
      out.push({ t: 'num', v: src.slice(i, j) })
      i = j
    } else if (/[A-Za-z_\u0080-\uffff]/.test(c)) {
      let j = i
      while (j < n && /[A-Za-z0-9_$.\u0080-\uffff]/.test(src[j])) j++
      out.push({ t: 'word', v: src.slice(i, j) })
      i = j
    } else {
      let j = i
      while (j < n && !/[\s()'"A-Za-z0-9_\u0080-\uffff]/.test(src[j])) j++
      if (j === i) j = i + 1
      out.push({ t: 'op', v: src.slice(i, j) })
      i = j
    }
  }
  return out
}

const isWord = (tok: Tok | undefined, w: string) => tok?.t === 'word' && tok.v.toLowerCase() === w

class Bad extends Error {}

function evalExpression(src: string): Tri {
  const toks = tokenize(src)
  if (!toks || toks.length === 0) return 'U'
  let pos = 0

  const or = (depth: number): Tri => {
    if (depth > MAX_DEPTH) throw new Bad()
    const parts = [and(depth)]
    while (isWord(toks[pos], 'or')) {
      pos++
      parts.push(and(depth))
    }
    if (parts.includes('T')) return 'T'
    return parts.every((p) => p === 'F') ? 'F' : 'U'
  }
  const and = (depth: number): Tri => {
    const parts = [not(depth)]
    while (isWord(toks[pos], 'and')) {
      pos++
      parts.push(not(depth))
    }
    if (parts.includes('F')) return 'F'
    return parts.every((p) => p === 'T') ? 'T' : 'U'
  }
  const not = (depth: number): Tri => {
    if (isWord(toks[pos], 'not')) {
      pos++
      if (depth > MAX_DEPTH) throw new Bad()
      const v = not(depth + 1)
      return v === 'T' ? 'F' : v === 'F' ? 'T' : 'U'
    }
    return primary(depth)
  }
  const atEnd = () => pos >= toks.length || toks[pos].t === 'rp' || isWord(toks[pos], 'and') || isWord(toks[pos], 'or')

  /** Skip tokens up to the end of this operand (balanced), return them. */
  const operand = (): Tok[] => {
    const taken: Tok[] = []
    let level = 0
    while (pos < toks.length) {
      const tok = toks[pos]
      if (level === 0 && (tok.t === 'rp' || isWord(tok, 'and') || isWord(tok, 'or'))) break
      if (tok.t === 'lp') level++
      if (tok.t === 'rp') level--
      taken.push(tok)
      pos++
    }
    if (level !== 0) throw new Bad()
    return taken
  }

  const primary = (depth: number): Tri => {
    const first = toks[pos]
    if (!first) throw new Bad()
    if (first.t === 'lp') {
      pos++
      const inner = or(depth + 1)
      if (toks[pos]?.t !== 'rp') throw new Bad()
      pos++
      // `(a + b) = c`: the group was only the start of a larger operand.
      return atEnd() ? inner : (operand(), 'U')
    }
    const taken = operand()
    if (taken.length === 0) throw new Bad()
    return constant(taken)
  }

  try {
    const v = or(0)
    return pos === toks.length ? v : 'U'
  } catch (e) {
    if (e instanceof Bad) return 'U'
    throw e
  }
}

function constant(taken: Tok[]): Tri {
  const [a, b, c] = taken
  if (taken.length === 1 && a.t === 'word') {
    const w = a.v.toLowerCase()
    return w === 'true' ? 'T' : w === 'false' ? 'F' : 'U'
  }
  // 'true'::boolean, 't'::boolean
  if (taken.length === 3 && a.t === 'str' && b.t === 'op' && b.v === '::' && isWord(c, 'boolean')) {
    const s = a.v.trim().toLowerCase()
    if (['t', 'true', 'yes', 'y', 'on', '1'].includes(s)) return 'T'
    if (['f', 'false', 'no', 'n', 'off', '0'].includes(s)) return 'F'
    return 'U'
  }
  // 1 = 1
  if (taken.length === 3 && a.t === 'num' && c.t === 'num' && b.t === 'op' && (b.v === '=' || b.v === '<>' || b.v === '!=')) {
    const same = Number(a.v) === Number(c.v)
    if (Number.isNaN(Number(a.v)) || Number.isNaN(Number(c.v))) return 'U'
    return (b.v === '=') === same ? 'T' : 'F'
  }
  return 'U'
}

/** True only when the expression is provably true for every row. Never throws. */
export function isConstantTrue(expr: string | null | undefined): boolean {
  if (typeof expr !== 'string') return false
  try {
    return evalExpression(expr) === 'T'
  } catch {
    return false
  }
}

/* ------------------------------------------------------------------------------------------------
 * Analysis (pure)
 * ---------------------------------------------------------------------------------------------- */

export function quoteIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`
}

/** A name or expression for a one-line message: no control characters, bounded. */
function excerpt(text: string, max = 200): string {
  const flat = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length > max ? `${flat.slice(0, max)}…` : flat
}

const COMMAND_WORD: Record<RawPolicy['command'], string> = {
  r: 'SELECT',
  a: 'INSERT',
  w: 'UPDATE',
  d: 'DELETE',
  '*': 'ALL',
}

const LEVEL_RANK: Record<Level, number> = { error: 0, warn: 1, info: 2 }

const enableRls = (table: string) => `alter table ${quoteIdent('public')}.${quoteIdent(table)} enable row level security;`

export function analyze(input: { tables: RawTable[]; policies: RawPolicy[] }): Finding[] {
  const findings: Finding[] = []
  const byTable = new Map<string, RawPolicy[]>()
  for (const p of input.policies) {
    const list = byTable.get(p.table)
    if (list) list.push(p)
    else byTable.set(p.table, [p])
  }

  for (const t of input.tables) {
    const policies = byTable.get(t.name) ?? []
    const exposed = t.exposedTo.some((r) => EXPOSED_ROLES.includes(r))
    const who = t.exposedTo.filter((r) => EXPOSED_ROLES.includes(r)).join(', ')
    const label = quoteIdent(excerpt(t.name, 80))

    if (!t.rls) {
      findings.push({
        level: exposed ? 'error' : 'info',
        rule: 'rls_disabled',
        table: t.name,
        policy: null,
        message: exposed
          ? `Table ${label} has row level security off and is granted to ${who}: anyone with the project's public key can read and change every row.`
          : `Table ${label} has row level security off. No API role holds a grant on it today.`,
        remediation: enableRls(t.name),
      })
      for (const p of policies) {
        findings.push({
          level: exposed ? 'error' : 'warn',
          rule: 'policy_without_rls',
          table: t.name,
          policy: p.name,
          message: `Policy ${quoteIdent(excerpt(p.name, 80))} on ${label} is not enforced: row level security is off on the table.`,
          remediation: enableRls(t.name),
        })
      }
      continue
    }

    if (!policies.some((p) => p.permissive)) {
      findings.push({
        level: 'info',
        rule: 'rls_enabled_no_policy',
        table: t.name,
        policy: null,
        message: `Table ${label} has row level security on and no permissive policy: only roles that bypass RLS (service role) can use it.`,
        remediation: null,
      })
    }

    for (const p of policies) {
      if (!p.permissive) continue
      const open = p.roles.filter((r) => EXPOSED_ROLES.includes(r))
      if (open.length === 0) continue
      const usingOpen = p.command !== 'a' && isConstantTrue(p.using)
      // WITH CHECK falls back to USING for ALL and UPDATE when it is not written out.
      const effectiveCheck = p.check ?? (p.command === 'w' || p.command === '*' ? p.using : null)
      const checkOpen = p.command !== 'r' && p.command !== 'd' && isConstantTrue(effectiveCheck)
      const readOnlyUse = p.command === 'r'
      const reads = p.command === 'r' || p.command === '*'
      const writes = p.command !== 'r'
      const hit =
        p.command === 'a' ? checkOpen : p.command === 'r' || p.command === 'd' ? usingOpen : usingOpen || checkOpen
      if (!hit) continue

      const parts: string[] = []
      if (usingOpen && p.command !== 'w') parts.push(reads && writes ? 'reads and writes' : readOnlyUse ? 'reads' : 'deletes')
      if (usingOpen && p.command === 'w') parts.push('updates of every row (USING)')
      if (checkOpen) parts.push('rewrites to any value (WITH CHECK)')
      const anon = open.includes('anon') || open.includes('public')
      findings.push({
        level: writes && anon ? 'error' : 'warn',
        rule: 'policy_always_true',
        table: t.name,
        policy: p.name,
        message:
          `Policy ${quoteIdent(excerpt(p.name, 80))} (${COMMAND_WORD[p.command]}) on ${label} is true for every row and applies to ${open.join(', ')}: ` +
          `it allows ${parts.join(' and ')}. Expression: ${excerpt(
            (usingOpen ? p.using : effectiveCheck) ?? '',
            200
          )}`,
        remediation: null,
      })
    }
  }

  return findings.sort(
    (a, b) =>
      LEVEL_RANK[a.level] - LEVEL_RANK[b.level] ||
      cmp(a.table, b.table) ||
      cmp(a.rule, b.rule) ||
      cmp(a.policy ?? '', b.policy ?? '')
  )
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

/* ------------------------------------------------------------------------------------------------
 * Reading the database
 * ---------------------------------------------------------------------------------------------- */

/**
 * One SELECT over the catalogs, printed as a single JSON document. Tables owned by an extension
 * (PostGIS' spatial_ref_sys, pg_net, ...) are skipped: the tenant cannot fix them and they would
 * only add noise. The `limit`s are one past the cap so a cut can be told from an exact fit.
 */
export const ADVISOR_QUERY = `with t as (
  select c.oid as oid, c.relname::pg_catalog.text as name, c.relrowsecurity as rls, c.relforcerowsecurity as forced,
    pg_catalog.array_cat(
      coalesce((
        select pg_catalog.array_agg(r.rolname::pg_catalog.text order by r.rolname)
        from pg_catalog.pg_roles r
        where r.rolname operator(pg_catalog.=) any (array['anon', 'authenticated'])
          and (
            pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
            or pg_catalog.has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
          )
      ), array[]::pg_catalog.text[]),
      case when exists (
        select 1 from pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
        where a.grantee operator(pg_catalog.=) 0
      ) or exists (
        select 1 from pg_catalog.pg_attribute at, pg_catalog.aclexplode(at.attacl) a
        where at.attrelid operator(pg_catalog.=) c.oid and at.attacl is not null and a.grantee operator(pg_catalog.=) 0
      ) then array['public']::pg_catalog.text[] else array[]::pg_catalog.text[] end
    ) as exposed_to
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
  where n.nspname operator(pg_catalog.=) 'public'
    and (c.relkind operator(pg_catalog.=) 'r' or c.relkind operator(pg_catalog.=) 'p')
    and not exists (
      select 1 from pg_catalog.pg_depend d
      where d.classid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass
        and d.objid operator(pg_catalog.=) c.oid and d.deptype operator(pg_catalog.=) 'e'
    )
  order by c.relname
  limit ${MAX_TABLES + 1}
), p as (
  select t.name as "table", pol.polname::pg_catalog.text as name, pol.polpermissive as permissive, pol.polcmd::pg_catalog.text as command,
    case when 0 operator(pg_catalog.=) any (pol.polroles) then array['public']::pg_catalog.text[]
         else array(
           select x.name from (
             select r.rolname::pg_catalog.text as name from pg_catalog.pg_roles r where r.oid operator(pg_catalog.=) any (pol.polroles)
             union
             select a.rolname::pg_catalog.text from pg_catalog.pg_roles a
             where a.rolname operator(pg_catalog.=) any (array['anon', 'authenticated'])
               and exists (
                 select 1 from pg_catalog.unnest(pol.polroles) m
                 where case when m operator(pg_catalog.=) 0 then false
                            when m operator(pg_catalog.=) a.oid then true
                            else pg_catalog.pg_has_role(a.oid, m, 'USAGE') end
               )
           ) x order by 1
         ) end as roles,
    pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) as "using",
    pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid) as "check"
  from pg_catalog.pg_policy pol
  join t on t.oid operator(pg_catalog.=) pol.polrelid
  order by t.name, pol.polname
  limit ${MAX_POLICIES + 1}
)
select pg_catalog.json_build_object(
  'tables', (select coalesce(pg_catalog.json_agg(pg_catalog.json_build_object('name', name, 'rls', rls, 'forced', forced, 'exposed_to', exposed_to)), '[]'::pg_catalog.json) from t),
  'policies', (select coalesce(pg_catalog.json_agg(pg_catalog.row_to_json(p)), '[]'::pg_catalog.json) from p)
)`

/**
 * What goes to psql on stdin: the query inside a read-only transaction that is never committed.
 * The query runs as a superuser, and a tenant can create operators and functions in `public`, so the
 * first statement pins the search path to the catalogs (nothing a tenant made is found by an
 * unqualified name) and the query also schema-qualifies every operator and function it uses.
 */
export const ADVISOR_SCRIPT = `begin read only;\nset local search_path = pg_catalog, pg_temp;\nset local statement_timeout = '20s';\n${ADVISOR_QUERY};\nrollback;\n`

const isString = (v: unknown): v is string => typeof v === 'string'
const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every(isString)
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

/** Reads what `ADVISOR_QUERY` prints, and throws on anything else: a clean report must mean clean. */
export function parseAdvisorOutput(text: string): { tables: RawTable[]; policies: RawPolicy[] } {
  let doc: unknown
  try {
    doc = JSON.parse(text.trim())
  } catch {
    throw new Error('Unexpected advisor output')
  }
  if (!isObject(doc) || !Array.isArray(doc.tables) || !Array.isArray(doc.policies)) {
    throw new Error('Unexpected advisor output')
  }
  const tables = doc.tables.map((row): RawTable => {
    if (!isObject(row) || !isString(row.name) || typeof row.rls !== 'boolean' || typeof row.forced !== 'boolean' || !isStringArray(row.exposed_to)) {
      throw new Error('Unexpected advisor output')
    }
    return { name: row.name, rls: row.rls, forced: row.forced, exposedTo: row.exposed_to }
  })
  const policies = doc.policies.map((row): RawPolicy => {
    if (
      !isObject(row) ||
      !isString(row.table) ||
      !isString(row.name) ||
      typeof row.permissive !== 'boolean' ||
      !isString(row.command) ||
      !['r', 'a', 'w', 'd', '*'].includes(row.command) ||
      !isStringArray(row.roles) ||
      !(row.using === null || isString(row.using)) ||
      !(row.check === null || isString(row.check))
    ) {
      throw new Error('Unexpected advisor output')
    }
    return {
      table: row.table,
      name: row.name,
      permissive: row.permissive,
      command: row.command as RawPolicy['command'],
      roles: row.roles,
      using: row.using,
      check: row.check,
    }
  })
  return { tables, policies }
}

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/
const inFlight = new Map<string, Promise<AdvisorReport>>()

async function measure(slug: string): Promise<AdvisorReport> {
  let output: string
  try {
    const database = await tenantDatabaseName(slug)
    const result = await runWithStdin(
      'docker',
      [
        'exec', '-i', dbContainerName(slug), 'psql', '-U', 'supabase_admin', '-d', database,
        '-X', '-q', '-tA', '-v', 'ON_ERROR_STOP=1', '-f', '-',
      ],
      ADVISOR_SCRIPT,
      { timeoutMs: 30_000 }
    )
    if (result.code !== 0) throw new AdvisorUnavailableError()
    output = result.stdout
  } catch (error) {
    // Docker's own message names containers and paths; the caller only learns that it failed.
    if (error instanceof AdvisorUnavailableError) throw error
    throw new AdvisorUnavailableError()
  }

  const parsed = parseAdvisorOutput(output)
  const truncated = parsed.tables.length > MAX_TABLES || parsed.policies.length > MAX_POLICIES
  const tables = parsed.tables.slice(0, MAX_TABLES)
  const kept = new Set(tables.map((t) => t.name))
  const policies = parsed.policies.slice(0, MAX_POLICIES).filter((p) => kept.has(p.table))
  const findings = analyze({ tables, policies })
  return {
    checkedAt: new Date().toISOString(),
    summary: {
      tables: tables.length,
      error: findings.filter((f) => f.level === 'error').length,
      warn: findings.filter((f) => f.level === 'warn').length,
      info: findings.filter((f) => f.level === 'info').length,
    },
    findings,
    truncated,
  }
}

/** Lint one project's public schema. Overlapping calls for the same project share one run. */
export function runSecurityAdvisor(slug: string): Promise<AdvisorReport> {
  if (typeof slug !== 'string' || !SLUG.test(slug)) return Promise.reject(new Error('Invalid project slug'))
  const running = inFlight.get(slug)
  if (running) return running
  const run = measure(slug).finally(() => {
    if (inFlight.get(slug) === run) inFlight.delete(slug)
  })
  inFlight.set(slug, run)
  return run
}
