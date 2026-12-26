import { beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  runWithStdin: vi.fn(),
  tenantDatabaseName: vi.fn(async () => 'supabase_multitenant'),
}))

vi.mock('@/lib/exec-stdin', () => ({ runWithStdin: mocks.runWithStdin }))
vi.mock('@/lib/backup', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/backup')>()),
  tenantDatabaseName: mocks.tenantDatabaseName,
}))

import {
  ADVISOR_QUERY,
  ADVISOR_SCRIPT,
  AdvisorUnavailableError,
  analyze,
  isConstantTrue,
  parseAdvisorOutput,
  quoteIdent,
  runSecurityAdvisor,
  type RawPolicy,
  type RawTable,
} from '../src/lib/security-advisor'

const table = (over: Partial<RawTable> = {}): RawTable => ({
  name: 't',
  rls: true,
  forced: false,
  exposedTo: ['anon', 'authenticated'],
  ...over,
})
const policy = (over: Partial<RawPolicy> = {}): RawPolicy => ({
  table: 't',
  name: 'p',
  permissive: true,
  command: 'r',
  roles: ['authenticated'],
  using: '(auth.uid() = user_id)',
  check: null,
  ...over,
})
const rules = (tables: RawTable[], policies: RawPolicy[]) =>
  analyze({ tables, policies }).map((f) => `${f.level}:${f.rule}:${f.table}${f.policy ? `:${f.policy}` : ''}`)

describe('isConstantTrue: the class is "an expression that is true for every row"', () => {
  // One row per shape pg_get_expr can print. Anything not on the true list must stay false: a
  // false positive teaches people to ignore the advisor, a false negative hides an open table.
  const TRUE_SHAPES = [
    'true',
    'TRUE',
    '(true)',
    '((true))',
    ' ( true ) ',
    "'t'::boolean",
    "'true'::boolean",
    '(1 = 1)',
    '1=1',
    '(2 = 2)',
    'true OR (a = b)',
    '((auth.uid() = user_id) OR true)',
    '((auth.uid() = user_id) OR (1 = 1))',
    '((a = b) OR (c = d) OR true)',
    '(true AND true)',
    '(NOT false)',
    '(false OR true)',
    '((((true))))',
  ]
  const NOT_TRUE_SHAPES = [
    '',
    '   ',
    'false',
    '(auth.uid() = user_id)',
    "(name = 'a OR true')",
    "(name = 'true')",
    '("true" = 1)',
    "(x = 'it''s OR true')",
    '(true AND (a = b))',
    '((a = b) AND true)',
    '(1 = 2)',
    '(NOT true)',
    "(role = 'x'::text)",
    '(a = b) OR (c = d)',
    'truex',
    'is_true(x)',
    '(true',
    'true)',
    '((a = b) OR',
  ]
  it.each(TRUE_SHAPES)('true: %s', (e) => expect(isConstantTrue(e)).toBe(true))
  it.each(NOT_TRUE_SHAPES)('not constant true: %j', (e) => expect(isConstantTrue(e)).toBe(false))
  it('null and undefined are not an expression', () => {
    expect(isConstantTrue(null)).toBe(false)
    expect(isConstantTrue(undefined)).toBe(false)
  })
  it('survives a pathological expression without hanging', () => {
    const deep = '('.repeat(5000) + 'true' + ')'.repeat(5000)
    const long = 'a = b OR '.repeat(20000) + 'c = d'
    const started = Date.now()
    expect(typeof isConstantTrue(deep)).toBe('boolean')
    expect(isConstantTrue(long)).toBe(false)
    expect(Date.now() - started).toBeLessThan(2000)
  })
})

describe('analyze: state x rule', () => {
  it('RLS off, granted to anon: error', () => {
    expect(rules([table({ rls: false })], [])).toEqual(['error:rls_disabled:t'])
  })
  it('RLS off, granted to PUBLIC: error', () => {
    expect(rules([table({ rls: false, exposedTo: ['public'] })], [])).toEqual(['error:rls_disabled:t'])
  })
  it('RLS off, no grants to anon/authenticated/public: info, not error', () => {
    expect(rules([table({ rls: false, exposedTo: [] })], [])).toEqual(['info:rls_disabled:t'])
  })
  it('RLS off with policies that therefore do nothing: both rules', () => {
    expect(rules([table({ rls: false })], [policy()])).toEqual([
      'error:policy_without_rls:t:p',
      'error:rls_disabled:t',
    ].sort())
  })
  it('RLS off, policies, not exposed: warn for the inert policy and info for RLS', () => {
    expect(rules([table({ rls: false, exposedTo: [] })], [policy()])).toEqual([
      'warn:policy_without_rls:t:p',
      'info:rls_disabled:t',
    ])
  })
  it('RLS on and no policy: info (locked down, only the service role gets in)', () => {
    expect(rules([table()], [])).toEqual(['info:rls_enabled_no_policy:t'])
  })
  it('RLS on with a sound policy: clean', () => {
    expect(rules([table()], [policy()])).toEqual([])
  })
  it('a restrictive policy alone is not a policy that lets anyone in', () => {
    expect(rules([table()], [policy({ permissive: false })])).toEqual(['info:rls_enabled_no_policy:t'])
  })
  it('does not double-report always-true policies on a table whose RLS is off', () => {
    expect(rules([table({ rls: false })], [policy({ using: 'true' })])).toEqual([
      'error:policy_without_rls:t:p',
      'error:rls_disabled:t',
    ].sort())
  })
})

describe('analyze: always-true policies', () => {
  const T = [table()]
  it('select using (true) for authenticated: warn', () => {
    expect(rules(T, [policy({ using: 'true' })])).toEqual(['warn:policy_always_true:t:p'])
  })
  it('select using (true) for anon: warn (reading is often intended)', () => {
    expect(rules(T, [policy({ using: 'true', roles: ['anon'] })])).toEqual(['warn:policy_always_true:t:p'])
  })
  it.each(['a', 'w', 'd', '*'] as const)('command %s open to anon: error', (command) => {
    expect(
      rules(T, [policy({ command, roles: ['anon'], using: command === 'a' ? null : 'true', check: command === 'a' || command === 'w' || command === '*' ? 'true' : null })])
    ).toEqual(['error:policy_always_true:t:p'])
  })
  it('a write open to PUBLIC: error', () => {
    expect(rules(T, [policy({ command: 'a', roles: ['public'], using: null, check: 'true' })])).toEqual([
      'error:policy_always_true:t:p',
    ])
  })
  it('a write open to authenticated only: warn', () => {
    expect(rules(T, [policy({ command: 'd', roles: ['authenticated'], using: 'true' })])).toEqual([
      'warn:policy_always_true:t:p',
    ])
  })
  it('UPDATE with a tight USING but an open WITH CHECK is flagged (rows can be rewritten to anything)', () => {
    const f = analyze({
      tables: T,
      policies: [policy({ command: 'w', using: '(auth.uid() = user_id)', check: 'true' })],
    })
    expect(f.map((x) => x.rule)).toEqual(['policy_always_true'])
    expect(f[0].message).toMatch(/WITH CHECK/)
  })
  it('ALL with only USING (true): the check defaults to USING, so it is open both ways', () => {
    const f = analyze({ tables: T, policies: [policy({ command: '*', roles: ['anon'], using: 'true', check: null })] })
    expect(f.map((x) => `${x.level}:${x.rule}`)).toEqual(['error:policy_always_true'])
  })
  it('INSERT reads only WITH CHECK: using is irrelevant', () => {
    expect(rules(T, [policy({ command: 'a', using: 'true', check: '(auth.uid() = user_id)' })])).toEqual([])
  })
  it('a policy limited to the service role is not exposed: clean', () => {
    expect(rules(T, [policy({ using: 'true', roles: ['service_role'] })])).toEqual([])
  })
  it('a policy that lists service_role AND anon is exposed through anon', () => {
    expect(rules(T, [policy({ using: 'true', roles: ['service_role', 'anon'] })])).toEqual(['warn:policy_always_true:t:p'])
  })
  it('a restrictive policy with true narrows nothing and opens nothing', () => {
    expect(rules(T, [policy({ using: 'true', permissive: false }), policy({ name: 'ok' })])).toEqual([])
  })
  it('an OR-true escape hatch is caught', () => {
    expect(rules(T, [policy({ using: '((auth.uid() = user_id) OR true)' })])).toEqual(['warn:policy_always_true:t:p'])
  })
  it('policies are matched to their own table, same policy name on two tables', () => {
    expect(
      rules(
        [table({ name: 'a' }), table({ name: 'b' })],
        [policy({ table: 'a', using: 'true' }), policy({ table: 'b' })]
      )
    ).toEqual(['warn:policy_always_true:a:p'])
  })
})

describe('analyze: output shape', () => {
  it('orders errors before warnings before info, then by table, and never loses a finding', () => {
    const out = analyze({
      tables: [table({ name: 'z', rls: false }), table({ name: 'a' }), table({ name: 'm', rls: false, exposedTo: [] })],
      policies: [],
    })
    expect(out.map((f) => `${f.level}:${f.table}`)).toEqual(['error:z', 'info:a', 'info:m'])
  })
  it('remediation quotes hostile identifiers instead of splicing them', () => {
    const out = analyze({ tables: [table({ name: 'x"; drop table y; --', rls: false })], policies: [] })
    expect(out[0].remediation).toBe('alter table "public"."x""; drop table y; --" enable row level security;')
  })
  it('a newline or unicode name stays inside the quotes', () => {
    expect(quoteIdent('å\nb')).toBe('"å\nb"')
  })
  it('long expressions are cut so one policy cannot bloat the page', () => {
    const big = `${'(a = b) OR '.repeat(500)}true`
    const f = analyze({ tables: [table()], policies: [policy({ using: big })] })
    expect(f[0].message.length).toBeLessThan(700)
  })
  it('no remediation for a finding that has no safe fix', () => {
    const f = analyze({ tables: [table()], policies: [policy({ using: 'true' })] })
    expect(f[0].remediation).toBeNull()
  })
})

describe('parseAdvisorOutput: refuses anything that is not exactly what the query prints', () => {
  const good = {
    tables: [{ name: 't', rls: true, forced: false, exposed_to: ['anon'] }],
    policies: [{ table: 't', name: 'p', permissive: true, command: 'r', roles: ['anon'], using: 'true', check: null }],
  }
  it('reads a good document', () => {
    expect(parseAdvisorOutput(JSON.stringify(good))).toEqual({
      tables: [{ name: 't', rls: true, forced: false, exposedTo: ['anon'] }],
      policies: [{ table: 't', name: 'p', permissive: true, command: 'r', roles: ['anon'], using: 'true', check: null }],
    })
  })
  it('tolerates surrounding whitespace', () => {
    expect(parseAdvisorOutput(`\n ${JSON.stringify(good)} \n`).tables).toHaveLength(1)
  })
  it.each([
    ['empty', ''],
    ['not json', 'psql: error'],
    ['array', '[]'],
    ['null', 'null'],
    ['tables missing', JSON.stringify({ policies: [] })],
    ['table name not a string', JSON.stringify({ ...good, tables: [{ ...good.tables[0], name: 1 }] })],
    ['rls not boolean', JSON.stringify({ ...good, tables: [{ ...good.tables[0], rls: 'yes' }] })],
    ['exposed_to not strings', JSON.stringify({ ...good, tables: [{ ...good.tables[0], exposed_to: [1] }] })],
    ['unknown command', JSON.stringify({ ...good, policies: [{ ...good.policies[0], command: 'x' }] })],
    ['using not string/null', JSON.stringify({ ...good, policies: [{ ...good.policies[0], using: 5 }] })],
  ])('throws on %s', (_n, text) => {
    expect(() => parseAdvisorOutput(text)).toThrow()
  })
})

describe('ADVISOR_QUERY', () => {
  it('is one read-only SELECT of catalog views: no DML/DDL keyword, only public, extension tables skipped', () => {
    const q = ADVISOR_QUERY.toLowerCase()
    expect(q).toMatch(/^\s*(with|select)\b/)
    for (const kw of ['insert ', 'update ', 'delete ', 'drop ', 'alter ', 'create ', 'truncate ', 'grant ', 'copy ']) {
      expect(q).not.toContain(kw)
    }
    expect(q).toContain("nspname operator(pg_catalog.=) 'public'")
    expect(q).toContain("deptype operator(pg_catalog.=) 'e'")
    expect(ADVISOR_QUERY.trim().endsWith(';')).toBe(false)
  })

  // The query runs as a superuser and a tenant can create operators and functions in `public`
  // (one named like a built-in, with exact argument types, beats the built-in). Pin the lookup path
  // AND name every operator and function: neither alone is the whole defence.
  it('pins the search path to the catalogs as the first statement after begin', () => {
    expect(ADVISOR_SCRIPT).toMatch(/^begin read only;\nset local search_path = pg_catalog, pg_temp;\n/)
  })

  const stripped = () =>
    ADVISOR_QUERY.replace(/'(?:[^']|'')*'/g, "''")
      .replace(/"(?:[^"]|"")*"/g, '"x"')
      .replace(/operator\(pg_catalog\.[^)]*\)/g, ' OP ')

  it('uses no bare operator: every one is operator(pg_catalog.<op>) or a cast', () => {
    const rest = stripped().replace(/::/g, ' CAST ')
    expect(rest.match(/[=<>!+\-*/%^|&~@#]+/g) ?? []).toEqual([])
  })

  it('calls no unqualified function: everything but SQL syntax is pg_catalog.<name>(', () => {
    const syntax = new Set(['in', 'any', 'exists', 'coalesce', 'as', 'array', 'when', 'and', 'or', 'on', 'by', 'then', 'else', 'from', 'where', 'select', 'not', 'case', 'join', 'union', 'with', 'limit', 'order'])
    const bare = [...stripped().matchAll(/(?<![\w.])([a-z_][a-z0-9_]*)\s*\(/g)].map((m) => m[1]).filter((n) => !syntax.has(n))
    expect(bare).toEqual([])
  })
})

describe('runSecurityAdvisor', () => {
  const doc = JSON.stringify({
    tables: [{ name: 'notes', rls: false, forced: false, exposed_to: ['anon', 'authenticated'] }],
    policies: [],
  })
  beforeEach(() => {
    mocks.runWithStdin.mockReset()
    mocks.tenantDatabaseName.mockReset()
    mocks.tenantDatabaseName.mockResolvedValue('supabase_multitenant')
  })

  it('execs psql in the tenant db container, read-only, SQL on stdin, no shell', async () => {
    mocks.runWithStdin.mockResolvedValue({ code: 0, stdout: doc, stderr: '' })
    const report = await runSecurityAdvisor('proj-a')
    const [cmd, args, stdin] = mocks.runWithStdin.mock.calls[0]
    expect(cmd).toBe('docker')
    expect(args.slice(0, 4)).toEqual(['exec', '-i', 'proj-a-db', 'psql'])
    expect(args).toContain('supabase_multitenant')
    expect(args).toContain('ON_ERROR_STOP=1')
    expect(args.some((a: string) => a.includes('select'))).toBe(false)
    expect(stdin).toMatch(/^begin read only;/)
    expect(stdin).toContain(ADVISOR_QUERY)
    expect(stdin.trim().endsWith('rollback;')).toBe(true)
    expect(report.summary).toEqual({ tables: 1, error: 1, warn: 0, info: 0 })
    expect(report.findings[0]).toMatchObject({ rule: 'rls_disabled', table: 'notes', level: 'error' })
    expect(report.truncated).toBe(false)
    expect(Number.isNaN(Date.parse(report.checkedAt))).toBe(false)
  })

  it('a psql failure is "unavailable", and the stderr text does not travel with it', async () => {
    mocks.runWithStdin.mockResolvedValue({ code: 1, stdout: '', stderr: 'Error response from daemon: No such container: proj-a-db secret' })
    const err = await runSecurityAdvisor('proj-a').catch((e) => e)
    expect(err).toBeInstanceOf(AdvisorUnavailableError)
    expect(String(err.message)).not.toContain('secret')
  })

  it('docker inspect failing (container gone) is "unavailable"', async () => {
    mocks.tenantDatabaseName.mockRejectedValue(new Error('Could not read the database name of proj-a (docker inspect exit 1)'))
    await expect(runSecurityAdvisor('proj-a')).rejects.toBeInstanceOf(AdvisorUnavailableError)
    expect(mocks.runWithStdin).not.toHaveBeenCalled()
  })

  it('a timeout is "unavailable"', async () => {
    mocks.runWithStdin.mockRejectedValue(new Error('docker timed out after 30000ms'))
    await expect(runSecurityAdvisor('proj-a')).rejects.toBeInstanceOf(AdvisorUnavailableError)
  })

  it('garbage on stdout with exit 0 is a parse error, not an empty (clean) report', async () => {
    mocks.runWithStdin.mockResolvedValue({ code: 0, stdout: 'WARNING: something\n', stderr: '' })
    const err = await runSecurityAdvisor('proj-a').catch((e) => e)
    expect(err).toBeInstanceOf(Error)
    expect(err).not.toBeInstanceOf(AdvisorUnavailableError)
  })

  it('cuts at 5000 tables and says so; the cut is never silent', async () => {
    const many = Array.from({ length: 5001 }, (_, i) => ({ name: `t${i}`, rls: false, forced: false, exposed_to: ['anon'] }))
    mocks.runWithStdin.mockResolvedValue({ code: 0, stdout: JSON.stringify({ tables: many, policies: [] }), stderr: '' })
    const report = await runSecurityAdvisor('proj-a')
    expect(report.truncated).toBe(true)
    expect(report.summary.tables).toBe(5000)
  })

  it('two overlapping calls for one project share a single psql run', async () => {
    let release: (v: unknown) => void = () => undefined
    mocks.runWithStdin.mockImplementation(() => new Promise((r) => (release = r)))
    const a = runSecurityAdvisor('proj-a')
    const b = runSecurityAdvisor('proj-a')
    await new Promise((r) => setTimeout(r, 5))
    release({ code: 0, stdout: doc, stderr: '' })
    await Promise.all([a, b])
    expect(mocks.runWithStdin).toHaveBeenCalledTimes(1)
    // and the slot is free again afterwards
    mocks.runWithStdin.mockResolvedValue({ code: 0, stdout: doc, stderr: '' })
    await runSecurityAdvisor('proj-a')
    expect(mocks.runWithStdin).toHaveBeenCalledTimes(2)
  })

  it('a failed run frees the slot (the next call tries again)', async () => {
    mocks.runWithStdin.mockResolvedValueOnce({ code: 1, stdout: '', stderr: 'x' })
    await expect(runSecurityAdvisor('proj-a')).rejects.toThrow()
    mocks.runWithStdin.mockResolvedValueOnce({ code: 0, stdout: doc, stderr: '' })
    await expect(runSecurityAdvisor('proj-a')).resolves.toBeTruthy()
  })

  it('different projects never share a run (no cross-tenant result)', async () => {
    mocks.runWithStdin.mockResolvedValueOnce({ code: 0, stdout: doc, stderr: '' })
    mocks.runWithStdin.mockResolvedValueOnce({
      code: 0,
      stdout: JSON.stringify({ tables: [], policies: [] }),
      stderr: '',
    })
    const [a, b] = await Promise.all([runSecurityAdvisor('proj-a'), runSecurityAdvisor('proj-b')])
    expect(a.summary.tables).toBe(1)
    expect(b.summary.tables).toBe(0)
  })

  it('refuses a slug that is not a plain project slug before touching docker', async () => {
    for (const bad of ['', '../x', 'a b', 'a;b', '-rm', 'A_B', 'a'.repeat(200)]) {
      await expect(runSecurityAdvisor(bad)).rejects.toThrow(/slug/)
    }
    expect(mocks.runWithStdin).not.toHaveBeenCalled()
  })
})
