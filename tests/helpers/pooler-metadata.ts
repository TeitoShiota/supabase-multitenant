import { spawnSync } from 'node:child_process'
import path from 'node:path'

import type { CommandResult } from '../../src/lib/external-db-apply'

/**
 * Model of the pooler's metadata database for the statements `external-db-apply.ts` sends through
 * `docker exec -i smbt-shared-pooler-db psql ... -f -`, besides `alter role` (each fake owns that).
 * It keeps the identity record the way the real volume does (one row, lost with the volume) and
 * answers the "were the pooler's migrations run" query.
 */
export class MetadataModel {
  record: { check: string; identity: string } | null = null
  /** What the migrated query answers. Tests that empty the volume set it to false. */
  migrated = true
  statements: string[] = []

  reset() {
    this.record = null
    this.migrated = false
  }

  /** Null when the statement is not one of the identity statements. */
  run(input: string): CommandResult | null {
    this.statements.push(input)
    if (input.includes('smbt.state') && input.startsWith('create schema')) {
      return ok(this.record ? `${this.record.check} ${this.record.identity}` : '')
    }
    const insert = /^insert into smbt\.state .* values \(1, '([0-9a-f]{64})', '([0-9a-f]{32})'\)/.exec(input)
    if (insert) {
      this.record = { check: insert[1], identity: insert[2] }
      return ok('')
    }
    if (input.includes("to_regclass('_supavisor.tenants')")) return ok(this.migrated ? '1' : '0')
    return null
  }
}

function ok(stdout: string): CommandResult {
  return { code: 0, stdout, stderr: '' }
}

/** A real self-signed certificate and its key (the panel now checks that the two belong together). */
export function makeTlsPair(dir: string, name: string): { cert: string; key: string } {
  const cert = path.join(dir, `${name}.crt`)
  const key = path.join(dir, `${name}.key`)
  const r = spawnSync(
    'openssl',
    ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=db.example.test', '-addext', 'subjectAltName=DNS:db.example.test', '-keyout', key, '-out', cert],
    { encoding: 'utf8' }
  )
  if (r.status !== 0) throw new Error(`openssl failed: ${r.stderr}`)
  return { cert, key }
}

/** A new certificate for an existing key (a renewal that keeps the key). */
export function reissueCert(key: string, certOut: string, cn = 'db.example.test'): void {
  const r = spawnSync('openssl', ['req', '-x509', '-new', '-key', key, '-days', '2', '-subj', `/CN=${cn}`, '-addext', `subjectAltName=DNS:${cn}`, '-out', certOut], { encoding: 'utf8' })
  if (r.status !== 0) throw new Error(`openssl failed: ${r.stderr}`)
}
