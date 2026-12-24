import { execFileSync, spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

import { defaultDeps, registerTenantOnPooler, unregisterTenantFromPooler, type PoolerDeps } from '../src/lib/external-db-apply'

const live = process.env.SMT_LIVE === '1'
const slug = 'live-1700000000001'
const PW = 'Pw-live-test-0123456789'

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
      execFileSync('docker', ['run', '-d', '--name', `${slug}-db`, '--network', `${slug}_default`, '-e', `POSTGRES_PASSWORD=${PW}`, 'postgres:16-alpine'])
      for (let i = 0; i < 30; i++) {
        if (sh('docker', ['exec', `${slug}-db`, 'pg_isready', '-U', 'postgres']).status === 0) break
        await new Promise((r) => setTimeout(r, 1000))
      }
      const r = await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW, POSTGRES_PORT: '5432', POSTGRES_DB: 'postgres' } }, deps)
      console.log('REGISTER', JSON.stringify(r))
      expect(r.status).toBe('registered')

      const psql = (user: string, pw: string, port: string, mode: string, db = 'postgres') =>
        sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${pw}`, '-e', `PGSSLMODE=${mode}`, 'postgres:16-alpine',
          'psql', '-h', '127.0.0.1', '-p', port, '-U', user, '-d', db, '-tAc', 'select current_user, ssl from pg_stat_ssl where pid = pg_backend_pid()'])
      for (const port of ['15432', '16543']) {
        const ok = psql(`postgres.${slug}`, PW, port, 'require')
        console.log('PSQL', port, ok.status, ok.stdout.trim(), ok.stderr.trim().slice(0, 200))
        expect(ok.status).toBe(0)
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

      expect((await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW } }, deps)).status).toBe('unchanged')

      // Isolation (constitution I): a second tenant, then every cross use of names and passwords.
      const slugB = 'live-1700000000002'
      const PWB = 'Pw-live-other-9876543210'
      sh('docker', ['network', 'create', `${slugB}_default`])
      execFileSync('docker', ['run', '-d', '--name', `${slugB}-db`, '--network', `${slugB}_default`, '-e', `POSTGRES_PASSWORD=${PWB}`, 'postgres:16-alpine'])
      for (let i = 0; i < 30; i++) {
        if (sh('docker', ['exec', `${slugB}-db`, 'pg_isready', '-U', 'postgres']).status === 0) break
        await new Promise((r) => setTimeout(r, 1000))
      }
      sh('docker', ['exec', `${slug}-db`, 'psql', '-U', 'postgres', '-c', 'create table only_in_a(x int)'])
      expect((await registerTenantOnPooler({ slug: slugB, env: { POSTGRES_PASSWORD: PWB } }, deps)).status).toBe('registered')
      expect((await registerTenantOnPooler({ slug, env: { POSTGRES_PASSWORD: PW } }, deps)).status).toBe('unchanged')
      const tables = (user: string, pw: string) => {
        const r = psql(user, pw, '15432', 'require')
        return r
      }
      const inA = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PW}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine', 'psql', '-h', '127.0.0.1', '-p', '15432', '-U', `postgres.${slug}`, '-d', 'postgres', '-tAc', "select count(*) from pg_tables where tablename='only_in_a'"])
      const inB = sh('docker', ['run', '--rm', '--network', 'host', '-e', `PGPASSWORD=${PWB}`, '-e', 'PGSSLMODE=require', 'postgres:16-alpine', 'psql', '-h', '127.0.0.1', '-p', '15432', '-U', `postgres.${slugB}`, '-d', 'postgres', '-tAc', "select count(*) from pg_tables where tablename='only_in_a'"])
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
      // The pooler survives a restart: tenants come back from its metadata database.
      sh('docker', ['restart', 'smbt-shared-pooler'])
      let back = 1
      for (let i = 0; i < 40 && back !== 0; i++) {
        await new Promise((r) => setTimeout(r, 1500))
        back = psql(`postgres.${slug}`, PW, '15432', 'require').status ?? 1
      }
      console.log('AFTER-RESTART', back)
      expect(back).toBe(0)
      await unregisterTenantFromPooler(slugB, deps)
      sh('docker', ['rm', '-f', `${slugB}-db`])
      sh('docker', ['network', 'rm', `${slugB}_default`])
      const del = await unregisterTenantFromPooler(slug, deps)
      console.log('UNREGISTER', JSON.stringify(del))
      const gone = psql(`postgres.${slug}`, PW, '15432', 'require')
      console.log('AFTERDELETE', gone.status, gone.stderr.trim().slice(0, 200))
      expect(gone.status).not.toBe(0)
    } finally {
      for (const c of [`${slug}-db`, 'live-1700000000002-db', 'smbt-shared-pooler', 'smbt-shared-pooler-db']) sh('docker', ['rm', '-f', c])
      sh('docker', ['network', 'rm', `${slug}_default`, 'live-1700000000002_default'])
      sh('docker', ['network', 'rm', 'smbt-shared-pooler-net'])
      sh('docker', ['volume', 'rm', 'smbt-shared-pooler-pgdata'])
      await fs.rm(dir, { recursive: true, force: true })
    }
  }, 300_000)
})
