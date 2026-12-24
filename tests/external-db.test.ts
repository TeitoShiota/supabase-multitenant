import { createHmac } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import {
  ExternalDbConfigError,
  buildConnectionStrings,
  buildTenantRegistration,
  connectionStringsForProject,
  curlConfig,
  isValidTenantSlug,
  loadExternalDbConfig,
  signPoolerJwt,
} from '../src/lib/external-db'

const base = { EXTERNAL_DB_HOST: 'db.example.test' }

describe('loadExternalDbConfig', () => {
  it('is off (null) unless EXTERNAL_DB_HOST is set, so an install that does not opt in opens nothing', () => {
    expect(loadExternalDbConfig({})).toBeNull()
    expect(loadExternalDbConfig({ EXTERNAL_DB_HOST: '' })).toBeNull()
    expect(loadExternalDbConfig({ EXTERNAL_DB_HOST: '   ' })).toBeNull()
  })

  it('defaults: session 5432, transaction 6543, all interfaces, self-signed', () => {
    expect(loadExternalDbConfig(base)).toEqual({
      host: 'db.example.test',
      sessionPort: 5432,
      transactionPort: 6543,
      bind: '0.0.0.0',
      tlsCertPath: null,
      tlsKeyPath: null,
      selfSigned: true,
    })
  })

  it('lowercases the host and accepts an IPv4 address', () => {
    expect(loadExternalDbConfig({ EXTERNAL_DB_HOST: 'DB.Example.TEST' })?.host).toBe('db.example.test')
    expect(loadExternalDbConfig({ EXTERNAL_DB_HOST: '203.0.113.7' })?.host).toBe('203.0.113.7')
  })

  it.each([
    'http://db.example.test',
    'db.example.test:5432',
    'db.example.test/path',
    'db example.test',
    'db.example.test\n',
    'db.example.test\nEVIL=1',
    'db.example.test;rm -rf /',
    '$(id).example.test',
    '`id`.example.test',
    '-leading-dash.example.test',
    'db..example.test',
    'db.example.test.',
    'dæ.example.test',
    'under_score.example.test',
    '[::1]',
    '::1',
    'a'.repeat(64) + '.example.test',
    'a.'.repeat(130) + 'test',
    "db.example.test'",
    'db.example.test"',
    'db\u0000.example.test',
    '999.1.1.1',
    '1.2.3',
    'localhost@evil.test',
  ])('refuses host %j', (host) => {
    expect(() => loadExternalDbConfig({ EXTERNAL_DB_HOST: host })).toThrow(ExternalDbConfigError)
  })

  it.each([
    ['EXTERNAL_DB_SESSION_PORT', '0'],
    ['EXTERNAL_DB_SESSION_PORT', '65536'],
    ['EXTERNAL_DB_SESSION_PORT', '-1'],
    ['EXTERNAL_DB_SESSION_PORT', '5432abc'],
    ['EXTERNAL_DB_SESSION_PORT', '1e3'],
    ['EXTERNAL_DB_SESSION_PORT', ' 5432'],
    ['EXTERNAL_DB_SESSION_PORT', '5432.5'],
    ['EXTERNAL_DB_SESSION_PORT', '0x1538'],
    ['EXTERNAL_DB_SESSION_PORT', '99999999999999999999'],
    ['EXTERNAL_DB_TRANSACTION_PORT', 'abc'],
    ['EXTERNAL_DB_TRANSACTION_PORT', '70000'],
  ])('refuses %s=%j', (key, value) => {
    expect(() => loadExternalDbConfig({ ...base, [key]: value })).toThrow(ExternalDbConfigError)
  })

  it('refuses the same port for both modes', () => {
    expect(() =>
      loadExternalDbConfig({ ...base, EXTERNAL_DB_SESSION_PORT: '6000', EXTERNAL_DB_TRANSACTION_PORT: '6000' })
    ).toThrow(/different/)
  })

  it('takes ports and bind address from the environment', () => {
    const cfg = loadExternalDbConfig({
      ...base,
      EXTERNAL_DB_SESSION_PORT: '15432',
      EXTERNAL_DB_TRANSACTION_PORT: '16543',
      EXTERNAL_DB_BIND: '10.0.2.1',
    })
    expect(cfg).toMatchObject({ sessionPort: 15432, transactionPort: 16543, bind: '10.0.2.1' })
  })

  it.each(['localhost', '10.0.2.1; id', '0.0.0.0\n', '::', '*', '256.0.0.1'])('refuses bind %j', (bind) => {
    expect(() => loadExternalDbConfig({ ...base, EXTERNAL_DB_BIND: bind })).toThrow(ExternalDbConfigError)
  })

  it('uses a supplied certificate and key, and is then not self-signed', () => {
    const cfg = loadExternalDbConfig({
      ...base,
      EXTERNAL_DB_TLS_CERT_PATH: '/etc/ssl/db/fullchain.pem',
      EXTERNAL_DB_TLS_KEY_PATH: '/etc/ssl/db/privkey.pem',
    })
    expect(cfg).toMatchObject({
      tlsCertPath: '/etc/ssl/db/fullchain.pem',
      tlsKeyPath: '/etc/ssl/db/privkey.pem',
      selfSigned: false,
    })
  })

  it('refuses a certificate without a key and a key without a certificate', () => {
    expect(() => loadExternalDbConfig({ ...base, EXTERNAL_DB_TLS_CERT_PATH: '/etc/c.pem' })).toThrow(/both/)
    expect(() => loadExternalDbConfig({ ...base, EXTERNAL_DB_TLS_KEY_PATH: '/etc/k.pem' })).toThrow(/both/)
  })

  it.each([
    'relative/cert.pem',
    './cert.pem',
    '/etc/../etc/cert.pem',
    '/etc/ssl/cert.pem\n',
    '/etc/ssl/cert\u0000.pem',
    '/etc/ssl/ce rt.pem',
    '/etc/ssl/cert,ro.pem',
    '/etc/ssl/cert:rw.pem',
    '/etc/ssl/"cert".pem',
    '/etc/ssl/$HOME.pem',
    '/' + 'a'.repeat(5000),
    '',
  ])('refuses a TLS path that is not a plain absolute path: %j', (p) => {
    // The path ends up in a `docker run -v <path>:<path>` argument: a `:` or `,` would add mount
    // options, whitespace/newline/NUL would split or truncate it.
    if (p === '') return expect(loadExternalDbConfig({ ...base, EXTERNAL_DB_TLS_CERT_PATH: p })).toMatchObject({ selfSigned: true })
    expect(() =>
      loadExternalDbConfig({ ...base, EXTERNAL_DB_TLS_CERT_PATH: p, EXTERNAL_DB_TLS_KEY_PATH: '/etc/k.pem' })
    ).toThrow(ExternalDbConfigError)
  })
})

describe('isValidTenantSlug', () => {
  it.each(['tms-prod-1797963665587', 'a', '---1797963665587', 'x1'])('accepts %j', (s) => {
    expect(isValidTenantSlug(s)).toBe(true)
  })

  it.each([
    '',
    'a.b',
    'postgres.other',
    'UPPER',
    'a b',
    'a/b',
    '../etc',
    'a\nb',
    'a\u0000b',
    'æøå',
    'a@b',
    'a:b',
    "a'b",
    'a;b',
    'a'.repeat(64),
    null,
    undefined,
    42,
    {},
    ['a'],
  ])('refuses %j', (s) => {
    expect(isValidTenantSlug(s as unknown as string)).toBe(false)
  })
})

describe('buildConnectionStrings', () => {
  const cfg = loadExternalDbConfig(base)!
  const slug = 'shop-1700000000000'

  it('routes by user name postgres.<slug>, never by host, in session and transaction mode', () => {
    const c = buildConnectionStrings(cfg, slug, { database: 'supabase_multitenant' })
    expect(c.user).toBe(`postgres.${slug}`)
    expect(c.session.url).toBe(
      `postgresql://postgres.${slug}:[YOUR-PASSWORD]@db.example.test:5432/supabase_multitenant?sslmode=require`
    )
    expect(c.transaction.url).toBe(
      `postgresql://postgres.${slug}:[YOUR-PASSWORD]@db.example.test:6543/supabase_multitenant?sslmode=require`
    )
    expect(c.session.port).toBe(5432)
    expect(c.transaction.port).toBe(6543)
    expect(c.psql).toBe(`psql "${c.session.url}"`)
  })

  it('says verify-full for a real certificate and tells self-signed users what they get', () => {
    const real = loadExternalDbConfig({
      ...base,
      EXTERNAL_DB_TLS_CERT_PATH: '/c.pem',
      EXTERNAL_DB_TLS_KEY_PATH: '/k.pem',
    })!
    expect(buildConnectionStrings(real, slug, { database: 'supabase_multitenant' }).session.url).toContain('sslmode=verify-full')
    const self = buildConnectionStrings(cfg, slug, { database: 'supabase_multitenant' })
    expect(self.sslmode).toBe('require')
    expect(self.sslNote).toMatch(/verify-full/)
    expect(self.sslNote).toMatch(/self-signed/i)
    expect(buildConnectionStrings(real, slug, { database: 'supabase_multitenant' }).sslNote).toMatch(/verify-full/)
  })

  it('never puts a password in the string unless asked, and percent-encodes it when asked', () => {
    const awkward = "p@ss:w/rd?#%&=+ 'æøå\"\n!*()"
    const c = buildConnectionStrings(cfg, slug, { database: 'supabase_multitenant', password: awkward })
    const url = new URL(c.session.url)
    expect(decodeURIComponent(url.password)).toBe(awkward)
    expect(url.username).toBe(`postgres.${slug}`)
    expect(url.hostname).toBe('db.example.test')
    expect(url.port).toBe('5432')
    expect(c.session.url).not.toContain('\n')
    expect(c.session.url).not.toContain(' ')
    expect(c.session.url).not.toMatch(/[!*'()]/)
  })

  it('refuses a slug that could change the user name or the URL', () => {
    for (const bad of ['a.b', 'a@b', 'a/b', 'a\nb', '', 'A']) {
      expect(() => buildConnectionStrings(cfg, bad, { database: 'supabase_multitenant' })).toThrow(ExternalDbConfigError)
    }
  })

  it('refuses a database name that is not a plain identifier', () => {
    for (const bad of ['a/b', 'a?x=1', 'a b', '', 'a'.repeat(64), 'a#b', 'a\nb', 'æ']) {
      expect(() => buildConnectionStrings(cfg, slug, { database: bad })).toThrow(ExternalDbConfigError)
    }
    expect(buildConnectionStrings(cfg, slug, { database: 'my_db1' }).session.url).toContain('/my_db1?')
  })

  it('is a pure function of its input: two projects differ only by user name', () => {
    const a = buildConnectionStrings(cfg, 'a-1', { database: 'supabase_multitenant' }).session.url
    const b = buildConnectionStrings(cfg, 'b-2', { database: 'supabase_multitenant' }).session.url
    expect(a.replace('a-1', 'X')).toBe(b.replace('b-2', 'X'))
  })
})

describe('buildTenantRegistration', () => {
  const input = {
    slug: 'shop-1700000000000',
    dbHost: 'shop-1700000000000-xr',
    dbPort: 5432,
    database: 'postgres',
    password: 'tenant-secret',
  }

  it('enforces TLS, requires an explicit user, and registers exactly one login: postgres', () => {
    const t = buildTenantRegistration(input).tenant
    expect(t.external_id).toBe(input.slug)
    expect(t.enforce_ssl).toBe(true)
    expect(t.require_user).toBe(true)
    expect(t.users).toHaveLength(1)
    expect(t.users[0]).toMatchObject({ db_user: 'postgres', db_password: 'tenant-secret' })
    expect(t.db_host).toBe('shop-1700000000000-xr')
    expect(t.upstream_ssl).toBe(false)
  })

  it('targets only the tenant\'s own database host, derived from its slug', () => {
    expect(buildTenantRegistration(input).tenant.db_host).toBe(`${input.slug}-xr`)
    expect(() => buildTenantRegistration({ ...input, dbHost: 'other-xr' })).toThrow(ExternalDbConfigError)
    expect(() => buildTenantRegistration({ ...input, dbHost: `${input.slug}-db.evil.test` })).toThrow(
      ExternalDbConfigError
    )
  })

  it.each([
    [{ slug: 'a.b' }],
    [{ slug: '' }],
    [{ password: '' }],
    [{ dbPort: 0 }],
    [{ dbPort: 70000 }],
    [{ dbPort: 5432.5 }],
    [{ dbPort: Number.NaN }],
    [{ database: 'a b' }],
  ])('refuses invalid input %j', (override) => {
    expect(() => buildTenantRegistration({ ...input, ...override })).toThrow(ExternalDbConfigError)
  })

  it('refuses a password with a NUL byte (it would be truncated in the pooler)', () => {
    expect(() => buildTenantRegistration({ ...input, password: 'a\u0000b' })).toThrow(ExternalDbConfigError)
  })

  it('caps pool and client limits per tenant', () => {
    const t = buildTenantRegistration(input).tenant
    expect(t.default_max_clients).toBeLessThanOrEqual(200)
    expect(t.default_pool_size).toBeLessThanOrEqual(20)
    expect(t.users[0].pool_size).toBe(t.default_pool_size)
  })
})

describe('signPoolerJwt', () => {
  it('produces a verifiable HS256 token that expires', () => {
    const secret = 'unit-test-secret-not-a-real-one-0123456789'
    const token = signPoolerJwt(secret, 1_700_000_000)
    const [h, p, s] = token.split('.')
    expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ alg: 'HS256', typ: 'JWT' })
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString())
    expect(claims.exp).toBe(1_700_000_060)
    expect(createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')).toBe(s)
  })

  it('refuses an empty or short secret', () => {
    expect(() => signPoolerJwt('', 1)).toThrow()
    expect(() => signPoolerJwt('short', 1)).toThrow()
  })
})

describe('curlConfig', () => {
  const opts = { method: 'PUT', url: 'http://127.0.0.1:4000/api/tenants/t1', bearer: 'a.b.c', body: '{"a":1}' }

  it('renders method, url, bearer header and body as a config read from stdin', () => {
    const c = curlConfig(opts)
    expect(c).toContain('request = "PUT"')
    expect(c).toContain('url = "http://127.0.0.1:4000/api/tenants/t1"')
    expect(c).toContain('header = "Authorization: Bearer a.b.c"')
    expect(c).toContain('header = "Content-Type: application/json"')
    expect(c).toContain('data-raw = "{\\"a\\":1}"')
  })

  it('keeps hostile body content on its own config line (quote, backslash, newline, CR, tab)', () => {
    const evil = JSON.stringify({ p: 'x"\nurl = "http://evil.test"\r\n\\ \t' })
    const lines = curlConfig({ ...opts, body: evil }).split('\n')
    expect(lines.filter((l) => l.startsWith('url ='))).toHaveLength(1)
    expect(lines.every((l) => !l.includes('evil.test') || l.startsWith('data-raw = '))).toBe(true)
  })

  it('refuses a bearer, method or url that could add config lines', () => {
    expect(() => curlConfig({ ...opts, bearer: 'a\nurl = "http://evil.test"' })).toThrow()
    expect(() => curlConfig({ ...opts, bearer: 'a"b' })).toThrow()
    expect(() => curlConfig({ ...opts, method: 'PUT\nurl=x' })).toThrow()
    expect(() => curlConfig({ ...opts, method: 'TRACE' })).toThrow()
    expect(() => curlConfig({ ...opts, url: 'http://127.0.0.1:4000/x"\nurl = "http://evil.test' })).toThrow()
    expect(() => curlConfig({ ...opts, url: 'file:///etc/passwd' })).toThrow()
  })

  it('refuses a body with a NUL byte', () => {
    expect(() => curlConfig({ ...opts, body: 'a\u0000b' })).toThrow()
  })
})

describe('connectionStringsForProject (what the project page shows)', () => {
  it('is null when the feature is off, so the dialog keeps saying it is unavailable', () => {
    expect(connectionStringsForProject({}, 'shop-1', 'supabase_multitenant')).toBeNull()
  })

  it('is null, not a crash, when the operator misconfigured it or the slug is hostile', () => {
    expect(connectionStringsForProject({ EXTERNAL_DB_HOST: 'bad host' }, 'shop-1', 'supabase_multitenant')).toBeNull()
    expect(connectionStringsForProject({ EXTERNAL_DB_HOST: 'db.example.test' }, 'a.b', 'supabase_multitenant')).toBeNull()
    expect(connectionStringsForProject({ EXTERNAL_DB_HOST: 'db.example.test' }, '', 'supabase_multitenant')).toBeNull()
  })

  it('returns strings without a password for a configured install', () => {
    const c = connectionStringsForProject({ EXTERNAL_DB_HOST: 'db.example.test' }, 'shop-1', 'supabase_multitenant')
    expect(c?.session.url).toContain('postgres.shop-1:[YOUR-PASSWORD]@db.example.test:5432')
    expect(JSON.stringify(c)).not.toMatch(/password=|:[^@\[]+@db/)
  })
})

describe('every connection string round-trips through a real URL parser (class: strings that change meaning when pasted)', () => {
  const hosts = ['db.example.test', 'a.b.c.example.test', '203.0.113.7', 'xn--bcher-kva.example']
  const slugs = ['a', 'shop-1700000000000', '---1700000000000', 'x'.repeat(60)]
  const passwords = [undefined, 'plain', '@:/?#[]!$&\'()*+,;=%', 'æøå€', ' ', '\t\r\n', '"`$(id)\\', '😀', '%41%2F', 'x'.repeat(1024)]
  for (const h of hosts) {
    for (const s of slugs) {
      for (const pw of passwords) {
        it(`host=${h} slug=${s.slice(0, 12)} pw=${JSON.stringify(pw)?.slice(0, 14)}`, () => {
          const cfg = loadExternalDbConfig({ EXTERNAL_DB_HOST: h })!
          const c = buildConnectionStrings(cfg, s, pw === undefined ? { database: 'supabase_multitenant' } : { database: 'supabase_multitenant', password: pw })
          for (const [e, port] of [[c.session, 5432], [c.transaction, 6543]] as const) {
            const u = new URL(e.url)
            expect(u.protocol).toBe('postgresql:')
            expect(u.hostname).toBe(h)
            expect(u.port).toBe(String(port))
            expect(decodeURIComponent(u.username)).toBe(`postgres.${s}`)
            expect(u.pathname).toBe('/supabase_multitenant')
            expect(u.search).toBe('?sslmode=require')
            expect(u.hash).toBe('')
            if (pw !== undefined) expect(decodeURIComponent(u.password)).toBe(pw)
          }
          // Safe inside the double quotes of the `psql "..."` line: no shell metacharacters survive.
          expect(c.psql.slice(6, -1)).not.toMatch(/["`$\\\s]/)
        })
      }
    }
  }
})
