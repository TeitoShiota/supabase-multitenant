import { execFileSync, spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

import { defaultDeps, registerTenantOnPooler, syncExternalDb, unregisterTenantFromPooler, type PoolerDeps } from '../src/lib/external-db-apply'
import { writeIssuedChainSync } from './helpers/cert-chain'
import { CHAIN_CELLS, writeChainCellsSync } from './helpers/chain-cells'

const live = process.env.SMT_LIVE === '1'
const slug = 'live-1700000000001'
const PW = 'Pw-live-test-0123456789'
// New projects keep their data here (project.ts), not in `postgres`: the URL the panel shows must land there.
const DB = 'supabase_multitenant'
// A real project database: the Supabase image, on the non-default port projects use (POSTGRES_PORT).
const TENANT_IMAGE = 'supabase/postgres:17.6.1.136'
const TENANT_PORT = '10123'

function sh(cmd: string, args: string[]) {
  return spawnSync(cmd, args, { encoding: 'utf8' })
}

describe.skipIf(!live)('live pooler', () => {
  it('registers a tenant and psql reaches it over TLS by user name', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'live-pooler-'))
    const deps: PoolerDeps = {
      ...defaultDeps,
      dir,
      env: { EXTERNAL_DB_HOST: 'localhost', EXTERNAL_DB_BIND: '127.0.0.1', EXTERNAL_DB_SESSION_PORT: '15432', EXTERNAL_DB_TRANSACTION_PORT: '16543' },
    }
    for (const c of [`${slug}-db`, 'live-1700000000002-db']) sh('docker', ['rm', '-f', c])
    try {
      sh('docker', ['network', 'create', `${slug}_default`])
      execFileSync('docker', ['run', '-d', '--name', `${slug}-db`, '--network', `${slug}_default`, '-e', `POSTGRES_PASSWORD=${PW}`, '-e', `POSTGRES_DB=${DB}`,
        '-e', `PGPORT=${TENANT_PORT}`, '-e', `POSTGRES_PORT=${TENANT_PORT}`, '-e', `PGDATABASE=${DB}`, TENANT_IMAGE])
      for (let i = 0; i < 90; i++) {
        if (sh('docker', ['exec', `${slug}-db`, 'pg_isready', '-h', 'localhost', '-p', TENANT_PORT, '-U', 'postgres']).status === 0) break
        await new Promise((r) => setTimeout(r, 1000))
      }
      // The image restarts once while it initialises; wait until it answers a query as supabase_admin.
      for (let i = 0; i < 60; i++) {
        if (sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'supabase_admin', '-d', DB, '-tAc', 'select 1']).stdout.trim() === '1') break
        await new Promise((r) => setTimeout(r, 1000))
      }
      // Precondition of the bug: a fresh project's `postgres` cannot create in its database.
      const createBefore = sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'supabase_admin', '-d', DB, '-tAc', "select has_database_privilege('postgres', current_database(), 'CREATE')"])
      console.log('CREATE-BEFORE', createBefore.stdout.trim())
      expect(createBefore.stdout.trim()).toBe('f')
      // A tenant that revoked API-role privileges must keep that revoke: turning external access on
      // grants `postgres` only (round-4 finding G). Set the revokes up before registration.
      const admin = (sql: string) => sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'supabase_admin', '-d', DB, '-v', 'ON_ERROR_STOP=1', '-tAc', sql])
      const setup = admin(
        'create table if not exists public.rv_secrets(i int); revoke all on public.rv_secrets from anon, authenticated; ' +
          'create or replace function public.rv_admin() returns int language sql security definer as $$ select 1 $$; ' +
          'revoke execute on function public.rv_admin() from public, anon, authenticated'
      )
      expect(setup.status).toBe(0)
      const exposed = () =>
        admin(
          "select has_table_privilege('anon', 'public.rv_secrets', 'SELECT') or has_function_privilege('anon', 'public.rv_admin()', 'EXECUTE') " +
            "or has_function_privilege('authenticated', 'public.rv_admin()', 'EXECUTE')"
        ).stdout.trim()
      expect(exposed()).toBe('f')
      // No public-schema grants here on purpose: registration alone must leave `postgres` able to
      // run db push (database CREATE and CREATE on public), whatever deploy's gateway step did.
      const r = await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)
      console.log('REGISTER', JSON.stringify(r))
      expect(r.status).toBe('registered')
      console.log('REVOKE-SURVIVES', exposed())
      expect(exposed()).toBe('f')

      const psql = (user: string, pw: string, port: string, mode: string, db = DB) =>
        sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${pw}`, '-e', `PGSSLMODE=${mode}`, 'postgres:16-alpine',
          'psql', '-h', '127.0.0.1', '-p', port, '-U', user, '-d', db, '-tAc', 'select current_database(), current_user, ssl from pg_stat_ssl where pid = pg_backend_pid()'])
      for (const port of ['15432', '16543']) {
        const ok = psql(`postgres.${slug}`, PW, port, 'require')
        console.log('PSQL', port, ok.status, ok.stdout.trim(), ok.stderr.trim().slice(0, 200))
        expect(ok.status).toBe(0)
        expect(ok.stdout.trim().startsWith(`${DB}|`)).toBe(true)
      }
      // `supabase db push` creates its bookkeeping schema and then applies the migration: the same DDL,
      // through both pooler modes, as the project's own `postgres` role (permission denied before the fix).
      for (const [port, n] of [['15432', 1], ['16543', 2]] as const) {
        const ddl = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PW}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine',
          'psql', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', port, '-U', `postgres.${slug}`, '-d', DB, '-tAc',
          `create schema if not exists ddl_check; create table public.push_${n}(i int)`])
        console.log('DDL', port, ddl.status, ddl.stderr.trim().slice(0, 200))
        expect(ddl.status).toBe(0)
      }
      // The real client, when asked for (needs network for npx): `supabase db push` with the URL the
      // Connect dialog shows, in both modes, in a throwaway project directory.
      if (process.env.SMT_LIVE_CLI === '1') {
        const proj = await fs.mkdtemp(path.join(os.tmpdir(), 'live-sbproj-'))
        await fs.mkdir(path.join(proj, 'supabase', 'migrations'), { recursive: true })
        for (const [port, n] of [['15432', 1], ['16543', 2]] as const) {
          await fs.writeFile(path.join(proj, 'supabase', 'migrations', `2026122500000${n}_cli${n}.sql`), `create table if not exists public.cli_push_${n}(i int);\ninsert into public.cli_push_${n} values (1);\n`)
          const url = `postgresql://postgres.${slug}:${encodeURIComponent(PW)}@localhost:${port}/${DB}?sslmode=require`
          const push = spawnSync('npx', ['-y', 'supabase@2.122.1', 'db', 'push', '--db-url', url], { cwd: proj, input: 'y\n', encoding: 'utf8', timeout: 240_000 })
          const out = `${push.stdout}${push.stderr}`.split(PW).join('<PW>')
          console.log('CLI-DB-PUSH', port, push.status, out.slice(-400))
          expect(push.status).toBe(0)
          expect(out).not.toContain('permission denied')
        }
        await fs.rm(proj, { recursive: true, force: true })
      }
      // The old default: `postgres` is a different, empty database. Writing a table into the real
      // one and reading it through the pooler proves the shown name reaches the project's data.
      sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'postgres', '-d', DB, '-c', 'create table app_data(x int)'])
      for (const port of ['15432', '16543']) {
        const r = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PW}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine',
          'psql', '-h', '127.0.0.1', '-p', port, '-U', `postgres.${slug}`, '-d', DB, '-tAc', 'select count(*) from app_data'])
        expect(r.stdout.trim()).toBe('0')
      }
      const wrongPw = psql(`postgres.${slug}`, 'nope', '15432', 'require')
      console.log('WRONGPW', wrongPw.status, wrongPw.stderr.trim().slice(0, 200))
      expect(wrongPw.status).not.toBe(0)
      const otherTenant = psql('postgres.other-1', PW, '15432', 'require')
      console.log('OTHER', otherTenant.status, otherTenant.stderr.trim().slice(0, 200))
      expect(otherTenant.status).not.toBe(0)
      const noUser = psql('postgres', PW, '15432', 'require')
      console.log('NOTENANT', noUser.status, noUser.stderr.trim().slice(0, 200))
      expect(noUser.status).not.toBe(0)
      const plain = psql(`postgres.${slug}`, PW, '15432', 'disable')
      console.log('PLAIN', plain.status, plain.stderr.trim().slice(0, 200))
      expect(plain.status).not.toBe(0)

      expect((await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)).status).toBe('unchanged')

      // Class A (constitution I): what a container on the project's network can reach.
      const onNet = (net: string, script: string) =>
        sh('docker', ['run', '--rm', '--network', net, '--entrypoint', '/bin/sh', 'alpine/socat:1.8.0.3', '-c', script])
      const dockerOut = (...a: string[]) => sh('docker', a).stdout.trim()
      // the pooler is on its private network only, and forwards nothing between networks
      expect(dockerOut('inspect', '-f', '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}', 'smbt-shared-pooler')).toBe('smbt-shared-pooler-net')
      expect(dockerOut('exec', 'smbt-shared-pooler', 'cat', '/proc/sys/net/ipv4/ip_forward')).toBe('0')
      expect(dockerOut('exec', `${slug}-xr`, 'cat', '/proc/sys/net/ipv4/ip_forward')).toBe('0')
      expect(dockerOut('inspect', '-f', '{{.HostConfig.ReadonlyRootfs}} {{.Config.User}}', `${slug}-xr`)).toBe('true 65534:65534')
      // the relay is the only other name the pooler side exposes: nothing named for the pooler resolves
      const resolves = onNet(`${slug}_default`, 'getent hosts smbt-shared-pooler smbt-shared-pooler-db')
      console.log('RESOLVE-POOLER', resolves.status, resolves.stdout.trim())
      expect(resolves.stdout.trim()).toBe('')
      // positive control: the same probe sees the project's own relay and database, so "CLOSED"
      // below means closed and not "the probe is broken"
      const control = onNet(`${slug}_default`, `getent hosts ${slug}-xr ${slug}-db; socat -u /dev/null TCP:${slug}-xr:5432,connect-timeout=2 && echo OPEN || echo CLOSED`)
      console.log('CONTROL', control.stdout.replace(/\n/g, ' | '))
      expect(control.stdout).toContain(`${slug}-xr`)
      expect(control.stdout.trim().endsWith('OPEN')).toBe(true)
      // every port a relay container listens on: exactly 5432 (0x1538) and nothing else
      const listening = dockerOut('exec', `${slug}-xr`, '/bin/sh', '-c', "awk 'NR>1 && $4==\"0A\" {print $2}' /proc/net/tcp /proc/net/tcp6")
      console.log('RELAY-LISTENERS', JSON.stringify(listening))
      // (loopback listeners such as Docker's embedded DNS at 127.0.0.11 are not reachable from outside the container)
      const reachable = listening.split('\n').filter(Boolean).filter((l) => !/^[0-9A-F]{6}7F:/.test(l) && !l.startsWith('00000000000000000000000001000000:'))
      expect(reachable.length).toBeGreaterThan(0)
      expect(reachable.every((l) => l.endsWith(':1538'))).toBe(true)
      // from the project network, the pooler's own ports (management, epmd, dist, plaintext proxy) are
      // not reachable by any name or address: probe the whole private subnet, not just one address
      const subnet = dockerOut('network', 'inspect', '-f', '{{(index .IPAM.Config 0).Subnet}}', 'smbt-shared-pooler-net')
      const poolerIp = dockerOut('inspect', '-f', '{{(index .NetworkSettings.Networks "smbt-shared-pooler-net").IPAddress}}', 'smbt-shared-pooler')
      console.log('POOLER-NET', subnet, poolerIp)
      for (const port of ['4000', '4369', '5432', '6543', '12100', '12104', '20000']) {
        const probe = onNet(`${slug}_default`, `socat -u /dev/null TCP:${poolerIp}:${port},connect-timeout=2 && echo OPEN || echo CLOSED`)
        console.log('PROBE', poolerIp, port, probe.stdout.trim())
        expect(probe.stdout.trim()).toBe('CLOSED')
      }

      // Isolation (constitution I): a second tenant, then every cross use of names and passwords.
      const slugB = 'live-1700000000002'
      const PWB = 'Pw-live-other-9876543210'
      sh('docker', ['network', 'create', `${slugB}_default`])
      execFileSync('docker', ['run', '-d', '--name', `${slugB}-db`, '--network', `${slugB}_default`, '-e', `POSTGRES_PASSWORD=${PWB}`, '-e', `POSTGRES_DB=${DB}`, TENANT_IMAGE])
      // The image restarts its server once after init: wait for several answers in a row.
      let stable = 0
      for (let i = 0; i < 120 && stable < 5; i++) {
        stable = sh('docker', ['exec', `${slugB}-db`, 'psql', '-U', 'supabase_admin', '-d', DB, '-tAc', 'select 1']).stdout.trim() === '1' ? stable + 1 : 0
        await new Promise((r) => setTimeout(r, 1000))
      }
      sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'supabase_admin', '-d', DB, '-c', 'create table only_in_a(x int)'])
      const rb = await registerTenantOnPooler({ slug: slugB, env: { POSTGRES_PASSWORD: PWB } }, deps); console.log('REG-B', JSON.stringify(rb)); expect(rb.status).toBe('registered')
      expect((await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)).status).toBe('unchanged')
      const tables = (user: string, pw: string) => {
        const r = psql(user, pw, '15432', 'require')
        return r
      }
      const inA = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PW}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine', 'psql', '-h', '127.0.0.1', '-p', '15432', '-U', `postgres.${slug}`, '-d', DB, '-tAc', "select count(*) from pg_tables where tablename='only_in_a'"])
      const inB = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PWB}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine', 'psql', '-h', '127.0.0.1', '-p', '15432', '-U', `postgres.${slugB}`, '-d', DB, '-tAc', "select count(*) from pg_tables where tablename='only_in_a'"])
      console.log('ISOLATION own-table A=', inA.stdout.trim(), 'B=', inB.stdout.trim())
      expect(inA.stdout.trim()).toBe('1')
      expect(inB.stdout.trim()).toBe('0')
      const cross = [
        [`postgres.${slug}`, PWB], [`postgres.${slugB}`, PW],
        [`postgres.${slug}.${slugB}`, PW], [`postgres.${slug.toUpperCase()}`, PW],
        [`postgres.${slug}%00`, PW], [`postgres.`, PW], [`.${slug}`, PW], [`supabase_admin.${slug}`, PW],
      ]
      for (const [u, p] of cross) {
        const r = tables(u, p)
        console.log('CROSS', JSON.stringify(u), r.status, r.stderr.trim().slice(0, 110))
        expect(r.status).not.toBe(0)
      }
      // Class C: renewing the certificate replaces the pooler; the other tenant stays reachable.
      const before = dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')
      const renewed = await fs.readdir(path.join(dir, 'tls'))
      console.log('TLS-FILES', JSON.stringify(renewed))
      sh('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
        '-keyout', path.join(dir, 'tls', 'key.pem'), '-out', path.join(dir, 'tls', 'cert.pem')])
      expect((await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)).status).not.toBe('error')
      const after = dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')
      expect(after).not.toBe(before)
      let bBack = 1
      for (let i = 0; i < 40 && bBack !== 0; i++) {
        await new Promise((r) => setTimeout(r, 1500))
        bBack = psql(`postgres.${slugB}`, PWB, '15432', 'require').status ?? 1
      }
      console.log('B-AFTER-REPLACE', bBack)
      expect(bBack).toBe(0)
      // The pooler survives a restart: tenants come back from its metadata database.
      sh('docker', ['restart', 'smbt-shared-pooler'])
      let back = 1
      for (let i = 0; i < 40 && back !== 0; i++) {
        await new Promise((r) => setTimeout(r, 1500))
        back = psql(`postgres.${slug}`, PW, '15432', 'require').status ?? 1
      }
      console.log('AFTER-RESTART', back)
      expect(back).toBe(0)

      // Finding K: pooler.env is lost (DATA_PATH restored or reinstalled) while the metadata volume
      // and the pooler survive. The next registration must not crash-loop; both tenants work again.
      await fs.rm(path.join(dir, 'pooler.env'))
      const t0 = Date.now()
      const lostA = await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)
      const lostB = await registerTenantOnPooler({ slug: slugB, env: { POSTGRES_PASSWORD: PWB } }, deps)
      console.log('LOST-POOLER-ENV', JSON.stringify([lostA, lostB]), `${Math.round((Date.now() - t0) / 1000)}s`)
      expect(lostA.status).toBe('registered')
      expect(lostB.status).toBe('registered')
      expect(dockerOut('inspect', '-f', '{{.State.Health.Status}} {{.RestartCount}}', 'smbt-shared-pooler')).toMatch(/^healthy 0$/)
      for (const [u, p] of [[`postgres.${slug}`, PW], [`postgres.${slugB}`, PWB]]) {
        let r = psql(u, p, '15432', 'require')
        for (let i = 0; i < 40 && r.status !== 0; i++) {
          await new Promise((res) => setTimeout(res, 1500))
          r = psql(u, p, '15432', 'require')
        }
        console.log('LOST-ENV-PSQL', u, r.status)
        expect(r.status).toBe(0)
      }

      // Finding L1: an OLDER pooler.env comes back from a DATA_PATH backup while the volume holds rows
      // written under the newer key. Markers from the backup must not make the tenants "unchanged".
      const backup = await fs.mkdtemp(path.join(os.tmpdir(), 'live-pooler-backup-'))
      await fs.cp(dir, backup, { recursive: true }) // backup: key K1 + its markers
      await fs.rm(path.join(dir, 'pooler.env'))
      await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps) // K2, rows rewritten under K2
      await registerTenantOnPooler({ slug: slugB, env: { POSTGRES_PASSWORD: PWB } }, deps)
      await fs.cp(path.join(backup, 'pooler.env'), path.join(dir, 'pooler.env')) // restore K1
      await fs.rm(path.join(dir, 'tenants'), { recursive: true, force: true })
      await fs.cp(path.join(backup, 'tenants'), path.join(dir, 'tenants'), { recursive: true }) // markers from K1 time
      const restored = await syncExternalDb(
        [{ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, { slug: slugB, env: { POSTGRES_PASSWORD: PWB } }],
        deps
      )
      console.log('RESTORED-OLD-ENV', JSON.stringify(restored))
      expect(restored.unchanged).toEqual([])
      for (const [u, p] of [[`postgres.${slug}`, PW], [`postgres.${slugB}`, PWB]]) {
        let r = psql(u, p, '15432', 'require')
        for (let i = 0; i < 40 && r.status !== 0; i++) {
          await new Promise((res) => setTimeout(res, 1500))
          r = psql(u, p, '15432', 'require')
        }
        console.log('RESTORED-OLD-ENV-PSQL', u, r.status)
        expect(r.status).toBe(0)
      }

      // Finding L2: the metadata volume is removed and recreated empty under the running pooler.
      sh('docker', ['rm', '-f', 'smbt-shared-pooler-db'])
      sh('docker', ['volume', 'rm', 'smbt-shared-pooler-pgdata'])
      const emptied = await syncExternalDb(
        [{ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, { slug: slugB, env: { POSTGRES_PASSWORD: PWB } }],
        deps
      )
      console.log('EMPTY-VOLUME', JSON.stringify(emptied))
      expect(emptied.skipped).toEqual([])
      for (const [u, p] of [[`postgres.${slug}`, PW], [`postgres.${slugB}`, PWB]]) {
        let r = psql(u, p, '15432', 'require')
        for (let i = 0; i < 40 && r.status !== 0; i++) {
          await new Promise((res) => setTimeout(res, 1500))
          r = psql(u, p, '15432', 'require')
        }
        console.log('EMPTY-VOLUME-PSQL', u, r.status)
        expect(r.status).toBe(0)
      }

      // Finding L3: a certificate with another certificate's key is refused; the working pooler stays.
      const tlsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'live-pooler-tls-'))
      for (const n of ['one', 'two']) {
        sh('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
          '-keyout', path.join(tlsDir, `${n}.key`), '-out', path.join(tlsDir, `${n}.crt`)])
      }
      const idBefore = dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')
      const badTls: PoolerDeps = { ...deps, env: { ...deps.env, EXTERNAL_DB_TLS_CERT_PATH: path.join(tlsDir, 'one.crt'), EXTERNAL_DB_TLS_KEY_PATH: path.join(tlsDir, 'two.key') } }
      const bad = await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, badTls)
      console.log('TLS-MISMATCH', JSON.stringify(bad))
      expect(bad.status).toBe('error')
      expect(dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')).toBe(idBefore)
      expect(psql(`postgres.${slug}`, PW, '15432', 'require').status).toBe(0)

      // Finding T: the check is an allow-list. Refused shapes leave the working pooler alone; a good
      // pair is served from panel-owned copies and verifies under verify-full; a replacement that
      // cannot start (session port taken) leaves the working pooler serving.
      const mk = (n: string, extra: string[], san = 'DNS:localhost') =>
        sh('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', ...(san ? ['-addext', `subjectAltName=${san}`] : []),
          '-keyout', path.join(tlsDir, `${n}.key`), '-out', path.join(tlsDir, `${n}.crt`), ...extra])
      mk('good', [])
      mk('sha1', ['-sha1'])
      mk('foreign', [], 'DNS:other.example')
      sh('openssl', ['x509', '-in', path.join(tlsDir, 'good.crt'), '-outform', 'DER', '-out', path.join(tlsDir, 'der.crt')])
      // Round 8 (T'): shapes a client rejects although the signature, host and validity look fine.
      mk('cnonly', [], '')
      sh('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp256k1', '-nodes', '-days', '2', '-subj', '/CN=localhost',
        '-addext', 'subjectAltName=DNS:localhost', '-keyout', path.join(tlsDir, 'k1.key'), '-out', path.join(tlsDir, 'k1.crt')])
      sh('openssl', ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '2', '-subj', '/CN=localhost',
        '-addext', 'subjectAltName=DNS:localhost', '-keyout', path.join(tlsDir, 'ed.key'), '-out', path.join(tlsDir, 'ed.crt')])
      mk('eku', ['-addext', 'extendedKeyUsage=clientAuth'])
      // Round 9 (T''): a CA-issued leaf. Alone (cert.pem instead of fullchain.pem) it is refused; with its CA it serves.
      writeIssuedChainSync(tlsDir, 'chn', 'localhost')
      const withTls = (n: string, cert = `${n}.crt`): PoolerDeps => ({
        ...deps, env: { ...deps.env, EXTERNAL_DB_TLS_CERT_PATH: path.join(tlsDir, cert), EXTERNAL_DB_TLS_KEY_PATH: path.join(tlsDir, `${n}.key`) },
      })
      const tenantArgs = { slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }
      for (const [label, d] of [['DER', withTls('good', 'der.crt')], ['SHA-1', withTls('sha1')], ['OTHER-HOST', withTls('foreign')], ['CN-ONLY', withTls('cnonly')], ['SECP256K1', withTls('k1')], ['ED25519', withTls('ed')], ['EKU-CLIENT', withTls('eku')], ['LEAF-ONLY', withTls('chn', 'chn-leaf.pem')]] as const) {
        const r = await registerTenantOnPooler(tenantArgs, d)
        console.log('TLS-REFUSED', label, r.status)
        expect(r.status).toBe('error')
        expect(dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')).toBe(idBefore)
        expect(psql(`postgres.${slug}`, PW, '15432', 'require').status).toBe(0)
      }
      const goodRegister = await registerTenantOnPooler(tenantArgs, withTls('good'))
      console.log('TLS-GOOD', goodRegister.status)
      expect(goodRegister.status).not.toBe('error')
      const verified = sh('docker', ['run', '--rm', '--network', 'host', '-v', `${path.join(tlsDir, 'good.crt')}:/root.crt:ro`, '-e', `PGPASSWORD=${PW}`,
        '-e', 'PGSSLMODE=verify-full', '-e', 'PGSSLROOTCERT=/root.crt', 'postgres:16-alpine',
        'psql', '-h', 'localhost', '-p', '15432', '-U', `postgres.${slug}`, '-d', DB, '-tAc', 'select 1'])
      console.log('VERIFY-FULL', verified.status, verified.stderr.trim().slice(0, 200))
      expect(verified.status).toBe(0)
      if (process.env.SMT_LIVE_CLI === '1') {
        // The real supabase CLI (Go TLS) with verify-full against the served certificate.
        const proj2 = await fs.mkdtemp(path.join(os.tmpdir(), 'live-sbvf-'))
        await fs.mkdir(path.join(proj2, 'supabase'), { recursive: true })
        const vf = spawnSync('npx', ['-y', 'supabase@2.122.1', 'migration', 'list', '--db-url',
          `postgresql://postgres.${slug}:${PW}@localhost:15432/${DB}?sslmode=verify-full&sslrootcert=${path.join(tlsDir, "good.crt")}`], {
          cwd: proj2, encoding: 'utf8', timeout: 240_000, env: { ...process.env, SUPABASE_TELEMETRY_DISABLED: '1' },
        })
        console.log('CLI-VERIFY-FULL', vf.status, `${vf.stdout}${vf.stderr}`.split(PW).join('<PW>').slice(-300))
        expect(vf.status).toBe(0)
      }
      // Round 9: the full chain (leaf + its CA) is accepted and verifies under verify-full with the CA as root.
      const chainRegister = await registerTenantOnPooler(tenantArgs, withTls('chn', 'chn.crt'))
      console.log('TLS-CHAIN', chainRegister.status)
      expect(chainRegister.status).not.toBe('error')
      const chainVerified = sh('docker', ['run', '--rm', '--network', 'host', '-v', `${path.join(tlsDir, 'chn-ca.pem')}:/root.crt:ro`, '-e', `PGPASSWORD=${PW}`,
        '-e', 'PGSSLMODE=verify-full', '-e', 'PGSSLROOTCERT=/root.crt', 'postgres:16-alpine',
        'psql', '-h', 'localhost', '-p', '15432', '-U', `postgres.${slug}`, '-d', DB, '-tAc', 'select 1'])
      console.log('CHAIN-VERIFY-FULL', chainVerified.status, chainVerified.stderr.trim().slice(0, 200))
      expect(chainVerified.status).toBe(0)
      if (process.env.SMT_LIVE_CLI === '1') {
        const proj3 = await fs.mkdtemp(path.join(os.tmpdir(), 'live-sbchain-'))
        await fs.mkdir(path.join(proj3, 'supabase'), { recursive: true })
        const cf = spawnSync('npx', ['-y', 'supabase@2.122.1', 'migration', 'list', '--db-url',
          `postgresql://postgres.${slug}:${encodeURIComponent(PW)}@localhost:15432/${DB}?sslmode=verify-full&sslrootcert=${path.join(tlsDir, 'chn-ca.pem')}`], {
          cwd: proj3, encoding: 'utf8', timeout: 240_000, env: { ...process.env, SUPABASE_TELEMETRY_DISABLED: '1' },
        })
        console.log('CLI-CHAIN-VERIFY-FULL', cf.status, `${cf.stdout}${cf.stderr}`.split(PW).join('<PW>').slice(-300))
        expect(cf.status).toBe(0)
      }
      // Round 10: the chain check is OpenSSL's own verdict. Every accepted shape is served by the REAL
      // pooler and verified by psql (verify-full) and, when asked for, the supabase CLI, trusting only
      // the private root. `cross` keeps the self-signed root BEFORE its cross-signed copy: a client that
      // trusts only the OLD root fails on it (OpenSSL takes the first matching issuer); `crossonly`
      // leaves the self-signed root out, which is the order in which the cross-signed copy helps.
      writeChainCellsSync(tlsDir, 'localhost')
      const verifyWith = (rootFile: string) =>
        sh('docker', ['run', '--rm', '--network', 'host', '-v', `${path.join(tlsDir, rootFile)}:/root.crt:ro`, '-e', `PGPASSWORD=${PW}`,
          '-e', 'PGSSLMODE=verify-full', '-e', 'PGSSLROOTCERT=/root.crt', 'postgres:16-alpine',
          'psql', '-h', 'localhost', '-p', '15432', '-U', `postgres.${slug}`, '-d', DB, '-tAc', 'select 1']).status
      const cliWith = async (rootFile: string) => {
        const dir4 = await fs.mkdtemp(path.join(os.tmpdir(), 'live-sbcell-'))
        await fs.mkdir(path.join(dir4, 'supabase'), { recursive: true })
        return spawnSync('npx', ['-y', 'supabase@2.122.1', 'migration', 'list', '--db-url',
          `postgresql://postgres.${slug}:${PW}@localhost:15432/${DB}?sslmode=verify-full&sslrootcert=${path.join(tlsDir, rootFile)}`], {
          cwd: dir4, encoding: 'utf8', timeout: 240_000, env: { ...process.env, SUPABASE_TELEMETRY_DISABLED: '1' },
        }).status
      }
      const cellVerdicts: Record<string, { newRoot: number | null; oldRoot: number | null; cliNew?: number | null; cliOld?: number | null }> = {}
      for (const cellName of CHAIN_CELLS) {
        const registered = await registerTenantOnPooler(tenantArgs, withTls(cellName, `${cellName}.crt`))
        console.log('CELL-REGISTER', cellName, registered.status)
        expect(registered.status).not.toBe('error')
        let v = verifyWith('root.pem')
        for (let i = 0; i < 20 && v !== 0; i++) {
          await new Promise((res) => setTimeout(res, 1500))
          v = verifyWith('root.pem')
        }
        cellVerdicts[cellName] = { newRoot: v, oldRoot: verifyWith('oldroot.pem') }
        if (process.env.SMT_LIVE_CLI === '1') {
          cellVerdicts[cellName].cliNew = await cliWith('root.pem')
          cellVerdicts[cellName].cliOld = await cliWith('oldroot.pem')
        }
        console.log('CELL-VERDICT', cellName, JSON.stringify(cellVerdicts[cellName]))
        // a client that trusts the new private root accepts every shape the check accepts
        expect(cellVerdicts[cellName].newRoot).toBe(0)
        if (process.env.SMT_LIVE_CLI === '1') expect(cellVerdicts[cellName].cliNew).toBe(0)
      }
      // a client that trusts only the old root: only the file without the self-signed root works
      expect(cellVerdicts.crossonly.oldRoot).toBe(0)
      expect(cellVerdicts.cross.oldRoot).not.toBe(0)
      if (process.env.SMT_LIVE_CLI === '1') {
        expect(cellVerdicts.crossonly.cliOld).toBe(0)
        expect(cellVerdicts.cross.cliOld).not.toBe(0)
      }
      const goodId = dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')
      sh('docker', ['rm', '-f', '-v', 'live-port-blocker'])
      execFileSync('docker', ['run', '-d', '--name', 'live-port-blocker', '-p', '127.0.0.1:17777:7777', 'postgres:16-alpine', 'nc', '-lk', '-p', '7777'])
      try {
        mk('next', [])
        const taken: PoolerDeps = { ...withTls('next'), env: { ...withTls('next').env, EXTERNAL_DB_SESSION_PORT: '17777' } }
        const failed = await registerTenantOnPooler(tenantArgs, taken)
        console.log('PORT-TAKEN', failed.status)
        expect(failed.status).toBe('error')
        expect(dockerOut('inspect', '-f', '{{.Id}}', 'smbt-shared-pooler')).toBe(goodId)
        expect(dockerOut('ps', '-a', '--filter', 'name=smbt-shared-pooler-previous', '--format', '{{.Names}}')).toBe('')
        expect(psql(`postgres.${slug}`, PW, '15432', 'require').status).toBe(0)
      } finally {
        sh('docker', ['rm', '-f', '-v', 'live-port-blocker'])
      }
      await unregisterTenantFromPooler(slugB, deps)
      sh('docker', ['rm', '-f', `${slugB}-db`])
      sh('docker', ['network', 'rm', `${slugB}_default`])
      const del = await unregisterTenantFromPooler(slug, deps)
      console.log('UNREGISTER', JSON.stringify(del))
      const gone = psql(`postgres.${slug}`, PW, '15432', 'require')
      console.log('AFTERDELETE', gone.status, gone.stderr.trim().slice(0, 200))
      expect(gone.status).not.toBe(0)

      // Turning the feature off removes the pooler and un-publishes its ports.
      await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: TENANT_PORT } }, deps)
      const off = await syncExternalDb([], { ...deps, env: {} })
      console.log('OFF', JSON.stringify(off))
      expect(off.removed).toEqual(expect.arrayContaining(['smbt-shared-pooler', 'smbt-shared-pooler-db']))
      expect(dockerOut('ps', '-a', '--filter', 'name=smbt-shared', '--format', '{{.Names}}')).toBe('')
      expect(psql(`postgres.${slug}`, PW, '15432', 'require').status).not.toBe(0)
    } finally {
      for (const c of [`${slug}-db`, `${slug}-xr`, 'live-1700000000002-db', 'live-1700000000002-xr', 'smbt-shared-pooler', 'smbt-shared-pooler-db']) sh('docker', ['rm', '-f', c])
      sh('docker', ['network', 'rm', `${slug}_default`, 'live-1700000000002_default'])
      sh('docker', ['network', 'rm', 'smbt-shared-pooler-net'])
      sh('docker', ['volume', 'rm', 'smbt-shared-pooler-pgdata'])
      await fs.rm(dir, { recursive: true, force: true })
    }
  }, 1_800_000)
})
