import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { readOperatorTls } from '../src/lib/external-db-apply'
import { ExternalDbConfigError } from '../src/lib/external-db'

/**
 * Card H (#164), review round 10. Class: "the chain check is a hand-written copy of what a
 * verify-full client does, so it disagrees with the client in both directions".
 * Rounds 7 to 9 closed the direction "accepted, but a client refuses". This file covers the other
 * one: certificate files that psql (`sslmode=verify-full`) and the supabase CLI 2.122.1 (`db push`)
 * both accept, and that the check refuses, so an operator with a valid chain cannot turn the
 * feature on. Every "accepted" cell is a shape a certificate authority or a common tool produces:
 * intermediates in another order, a critical certificatePolicies extension, a cross-signed root
 * after the self-signed one, a sub-CA constrained the way the CA/Browser Forum rules prescribe
 * (permitted dNSName plus excluded iPAddress ranges), a repeated intermediate, and a CA bundle
 * appended after the root.
 *
 * Each cell is first judged by OpenSSL itself (`openssl verify -purpose sslserver`, the library
 * libpq uses, with only the private root trusted), so the expectation is not this file's opinion.
 * The "refused" cells are guards: they must stay refused when the check is loosened.
 *
 * Limit of the evidence: psql and the CLI were run against a plain TLS endpoint that serves the file
 * as it is, not against the pooler. For the cells whose blocks are reordered, repeated or extra
 * (swapped, cross, dupint, extraca) the pooler may serve something else than the file. Run those
 * four against the real pooler before relying on "accepts"; a shape the pooler cannot serve
 * correctly belongs in the refused list, with the reason. critpol and ncbr have the same block
 * layout as the control and differ only in an extension of the intermediate.
 */
describe('operator certificate: chains a verify-full client accepts (#164, review round 10)', () => {
  const HOST = 'db.example.test'
  let root: string
  let serial = 1000
  const p = (name: string) => path.join(root, name)
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`)
  }

  const CA = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  const EXT = [
    '[ca]', ...CA,
    '[capol]', ...CA, 'certificatePolicies=critical,2.23.140.1.2.1',
    '[canc]', ...CA,
    'nameConstraints=critical,permitted;DNS:example.test,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0',
    '[leaf]', 'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth', `subjectAltName=DNS:${HOST}`, 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '',
  ].join('\n')
  const ROOT_EXT = ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']

  /** Sign the request `<name>.csr` with `issuer`, using section `sec` of the extension file. */
  const sign = (name: string, issuer: string, sec: string, out: string, hash = 'sha256') =>
    ossl(['x509', '-req', '-in', p(`${name}.csr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(serial++),
      '-days', '50', `-${hash}`, '-extfile', p('ext.cnf'), '-extensions', sec, '-out', p(out)])
  const request = (name: string, subject: string) =>
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', subject, '-keyout', p(`${name}.key`), '-out', p(`${name}.csr`)])
  const selfSignedCa = (name: string) =>
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', `/CN=rv10-${name}`, ...ROOT_EXT, '-keyout', p(`${name}.key`), '-out', p(`${name}.pem`)])
  const ca = (name: string, issuer: string, sec: string, hash = 'sha256') => {
    request(name, `/CN=rv10-${name}`)
    sign(name, issuer, sec, `${name}.pem`, hash)
  }
  const leaf = (name: string, issuer: string) => {
    request(name, `/CN=${HOST}`)
    sign(name, issuer, 'leaf', `${name}.leaf.pem`)
  }
  /** Cell `<name>.pem` = the leaf of `leafName`, then the given blocks; `<name>.key` = the leaf's key. */
  const cell = async (name: string, leafName: string, blocks: string[]) => {
    const parts = [`${leafName}.leaf.pem`, ...blocks.map((b) => `${b}.pem`)]
    await fs.writeFile(p(`${name}.pem`), Buffer.concat(await Promise.all(parts.map((part) => fs.readFile(p(part))))))
    await fs.copyFile(p(`${leafName}.key`), p(`${name}.key`))
    leafOf.set(name, leafName)
  }
  const leafOf = new Map<string, string>()

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'h-rv10-'))
    await fs.writeFile(p('ext.cnf'), EXT)
    selfSignedCa('root')
    selfSignedCa('oldroot')
    // the same root key and name, cross-signed by an older root (what a CA serves while a new root spreads)
    ossl(['req', '-new', '-key', p('root.key'), '-subj', '/CN=rv10-root', '-out', p('rootx.csr')])
    sign('rootx', 'oldroot', 'ca', 'rootx.pem')

    ca('int1', 'root', 'ca')
    ca('int2', 'int1', 'ca')
    leaf('l2', 'int2')
    await cell('ordered', 'l2', ['int2', 'int1'])
    await cell('swapped', 'l2', ['int1', 'int2'])
    await cell('dupint', 'l2', ['int2', 'int2', 'int1'])
    await cell('strayroot', 'l2', ['oldroot'])
    await cell('dupwrong', 'l2', ['int1', 'int1'])

    ca('intpol', 'root', 'capol')
    leaf('lp', 'intpol')
    await cell('critpol', 'lp', ['intpol'])

    ca('intc', 'root', 'ca')
    leaf('lc', 'intc')
    await cell('cross', 'lc', ['intc', 'root', 'rootx'])
    await cell('extraca', 'lc', ['intc', 'root', 'oldroot'])
    await cell('crossnoint', 'lc', ['root', 'rootx'])

    ca('intnc', 'root', 'canc')
    leaf('ln', 'intnc')
    await cell('ncbr', 'ln', ['intnc'])

    ca('int2s', 'int1', 'ca', 'sha1')
    leaf('ls', 'int2s')
    await cell('swapsha1', 'ls', ['int1', 'int2s'])
  }, 120_000)

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  const check = (name: string) => readOperatorTls(p(`${name}.pem`), p(`${name}.key`), HOST, p('copies'))
  /** What a client that trusts only the private root decides, given the file's blocks as the served chain. */
  const clientAccepts = (name: string) =>
    spawnSync('openssl', ['verify', '-purpose', 'sslserver', '-verify_hostname', HOST, '-auth_level', '2',
      '-CAfile', p('root.pem'), '-untrusted', p(`${name}.pem`), p(`${leafOf.get(name)}.leaf.pem`)], { encoding: 'utf8' }).status === 0

  const accepted: Array<[string, string]> = [
    ['leaf + two intermediates in issuing order (control)', 'ordered'],
    ['two intermediates in the other order', 'swapped'],
    ['an intermediate with a critical certificatePolicies extension', 'critpol'],
    ['a cross-signed copy of the root after the self-signed root', 'cross'],
    ['an intermediate with permitted dNSName and excluded iPAddress constraints', 'ncbr'],
    ['one intermediate block twice', 'dupint'],
    ['an unrelated CA certificate after the root', 'extraca'],
  ]
  it.each(accepted)('accepts %s', async (_label, name) => {
    expect(clientAccepts(name), `${name}: OpenSSL refuses this cell, the fixture is wrong`).toBe(true)
    await expect(check(name)).resolves.toBeTruthy()
  })

  const refused: Array<[string, string]> = [
    ['a leaf followed only by an unrelated self-signed CA (its issuer is missing)', 'strayroot'],
    ['intermediates out of order when one of them is SHA-1 signed', 'swapsha1'],
    ['a repeated intermediate when the issuing one is missing', 'dupwrong'],
    ['a root and its cross-signed copy without the intermediate that issued the leaf', 'crossnoint'],
  ]
  it.each(refused)('still refuses %s, naming the certificate path', async (_label, name) => {
    expect(clientAccepts(name), `${name}: OpenSSL accepts this cell, the fixture is wrong`).toBe(false)
    const error = await check(name).then(
      () => null,
      (e: unknown) => e
    )
    expect(error, `${name} was accepted`).toBeInstanceOf(ExternalDbConfigError)
    expect(String((error as Error).message)).toContain(p(`${name}.pem`))
  })
})
