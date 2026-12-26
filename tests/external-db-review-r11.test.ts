import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { readOperatorTls } from '../src/lib/external-db-apply'
import { ExternalDbConfigError } from '../src/lib/external-db'

/**
 * Card H (#164), review round 11. Class: "which blocks of the file count as trust anchors for the
 * OpenSSL call". The check trusts every block whose issuer is not in the file, and runs OpenSSL with
 * `-partial_chain`. A second copy of the leaf is such a block when the issuing certificate is
 * missing, and with `-partial_chain` a leaf that is itself in the trust store verifies on its own.
 * So `cert.pem` twice is accepted, although `cert.pem` once is refused and a client that holds only
 * the root refuses both: the missing intermediate is still missing.
 *
 * Each cell is first judged by OpenSSL with only the private root trusted (what a verify-full client
 * holds), so the expectation is not this file's opinion. Not run against the pooler or a client.
 */
describe('operator certificate: a copy of the leaf is not a trust anchor (#164, review round 11)', () => {
  const HOST = 'db.example.test'
  let root: string
  let serial = 3000
  const p = (name: string) => path.join(root, name)
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`)
  }
  const CA = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  const EXT = [
    '[ca]', ...CA,
    '[leaf]', 'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth', `subjectAltName=DNS:${HOST}`, 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '',
  ].join('\n')
  const ROOT_EXT = ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']
  const request = (name: string, subject: string) =>
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', subject, '-keyout', p(`${name}.key`), '-out', p(`${name}.csr`)])
  const sign = (name: string, issuer: string, sec: string, out: string) =>
    ossl(['x509', '-req', '-in', p(`${name}.csr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(serial++),
      '-days', '50', '-sha256', '-extfile', p('ext.cnf'), '-extensions', sec, '-out', p(out)])
  const selfSignedCa = (name: string) =>
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', `/CN=rv11-${name}`, ...ROOT_EXT, '-keyout', p(`${name}.key`), '-out', p(`${name}.pem`)])
  /** Cell `<name>.pem` = the given blocks in order; `<name>.key` = the leaf's key. */
  const cell = async (name: string, blocks: string[]) => {
    await fs.writeFile(p(`${name}.pem`), Buffer.concat(await Promise.all(blocks.map((b) => fs.readFile(p(b))))))
    await fs.copyFile(p('l.key'), p(`${name}.key`))
  }

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'h-rv11-'))
    await fs.writeFile(p('ext.cnf'), EXT)
    selfSignedCa('root')
    selfSignedCa('other')
    request('int', '/CN=rv11-int')
    sign('int', 'root', 'ca', 'int.pem')
    request('l', `/CN=${HOST}`)
    sign('l', 'int', 'leaf', 'l.leaf.pem')

    await cell('fullchain', ['l.leaf.pem', 'int.pem'])
    await cell('leafint-leaf', ['l.leaf.pem', 'int.pem', 'l.leaf.pem'])
    await cell('leaf-leaf-int', ['l.leaf.pem', 'l.leaf.pem', 'int.pem'])
    await cell('leafonly', ['l.leaf.pem'])
    await cell('leaftwice', ['l.leaf.pem', 'l.leaf.pem'])
    await cell('leafthrice', ['l.leaf.pem', 'l.leaf.pem', 'l.leaf.pem'])
    await cell('leaftwice-other', ['l.leaf.pem', 'l.leaf.pem', 'other.pem'])
  }, 120_000)

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  const check = (name: string) => readOperatorTls(p(`${name}.pem`), p(`${name}.key`), HOST, p('copies'))
  /** What a client that trusts only the private root decides, given the file's blocks as the served chain. */
  const clientAccepts = (name: string) =>
    spawnSync('openssl', ['verify', '-purpose', 'sslserver', '-verify_hostname', HOST, '-auth_level', '2',
      '-CAfile', p('root.pem'), '-untrusted', p(`${name}.pem`), p('l.leaf.pem')], { encoding: 'utf8' }).status === 0

  const accepted: Array<[string, string]> = [
    ['leaf + intermediate, root left out (control)', 'fullchain'],
    ['leaf + intermediate + the leaf again', 'leafint-leaf'],
    ['the leaf twice, then the intermediate', 'leaf-leaf-int'],
  ]
  it.each(accepted)('accepts %s', async (_label, name) => {
    expect(clientAccepts(name), `${name}: OpenSSL refuses this cell, the fixture is wrong`).toBe(true)
    await expect(check(name)).resolves.toBeTruthy()
  })

  const refused: Array<[string, string]> = [
    ['the leaf alone, its issuer missing (control, round 9)', 'leafonly'],
    ['the leaf twice, its issuer missing', 'leaftwice'],
    ['the leaf three times, its issuer missing', 'leafthrice'],
    ['the leaf twice and an unrelated self-signed CA, its issuer missing', 'leaftwice-other'],
  ]
  it.each(refused)('refuses %s, naming the certificate path', async (_label, name) => {
    expect(clientAccepts(name), `${name}: OpenSSL accepts this cell, the fixture is wrong`).toBe(false)
    const error = await check(name).then(
      () => null,
      (e: unknown) => e
    )
    expect(error, `${name} was accepted`).toBeInstanceOf(ExternalDbConfigError)
    expect(String((error as Error).message)).toContain(p(`${name}.pem`))
  })
})
