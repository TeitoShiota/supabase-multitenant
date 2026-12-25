import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { readOperatorTls } from '../src/lib/external-db-apply'
import { ExternalDbConfigError } from '../src/lib/external-db'

/**
 * Card H (#164), reviewer round 9. Class: "the certificate allow-list checks the leaf only".
 * The pooler serves EVERY block of the operator's certificate file as the chain, and a
 * `sslmode=verify-full` client (libpq/psql, the supabase CLI's Go TLS) verifies each link of it.
 * Live against supavisor 2.10.6, each refused cell below passed the check, replaced a healthy pooler,
 * and then failed verify-full with psql and/or the supabase CLI 2.122.1 (`migration list`, the
 * connection path of `db push`): a leaf without its intermediate (the most common operator mistake:
 * cert.pem instead of fullchain.pem), an intermediate that did not issue the leaf, a SHA-1, non-CA,
 * expired, keyCertSign-less, clientAuth-only, name-constrained, path-length-exceeding or
 * unknown-critical intermediate, an RSA-1024 / secp256k1 intermediate, and on the leaf itself
 * EKU anyExtendedKeyUsage only and nsCertType without SSL server (OpenSSL refuses both for a server).
 */
describe('operator certificate: every certificate in the served chain (#164, reviewer round 9)', () => {
  const HOST = 'db.example.test'
  let root: string
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`)
  }
  const p = (name: string) => path.join(root, name)
  const cat = async (out: string, ...parts: string[]) =>
    fs.writeFile(p(out), Buffer.concat(await Promise.all(parts.map((part) => fs.readFile(p(part))))))

  const EXT = [
    '[ca]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
    'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[leaf]', 'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth', `subjectAltName=DNS:${HOST}`, 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[noca]', 'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature',
    'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[kunosign]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,digitalSignature,cRLSign',
    'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[nc]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
    'nameConstraints=critical,permitted;DNS:other.test', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[pl0]', 'basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign,cRLSign',
    'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[critx]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
    '1.2.3.4.5.6.7=critical,DER:05:00', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '[ekuclient]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
    'extendedKeyUsage=clientAuth', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
    '',
  ].join('\n')

  /** CA cert `name` (section `sec`) signed by `issuer`; key options default to RSA 2048. */
  const ca = (name: string, issuer: string, sec: string, o: { key?: string[]; hash?: string; dates?: string[] } = {}) => {
    ossl(['req', '-new', ...(o.key ?? ['-newkey', 'rsa:2048']), '-nodes', '-subj', `/CN=rv9-${name}`, '-keyout', p(`${name}.key`), '-out', p(`${name}.csr`)])
    ossl(['x509', '-req', '-in', p(`${name}.csr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(Math.floor(Math.random() * 1e9)),
      ...(o.dates ?? ['-days', '50']), `-${o.hash ?? 'sha256'}`, '-extfile', p('ext.cnf'), '-extensions', sec, '-out', p(`${name}.pem`)])
  }
  /** Leaf for HOST issued by `issuer`, written as `<name>.leaf.pem` + `<name>.key`. */
  const leaf = (name: string, issuer: string) => {
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${HOST}`, '-keyout', p(`${name}.key`), '-out', p(`${name}.lcsr`)])
    ossl(['x509', '-req', '-in', p(`${name}.lcsr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(Math.floor(Math.random() * 1e9)),
      '-days', '40', '-sha256', '-extfile', p('ext.cnf'), '-extensions', 'leaf', '-out', p(`${name}.leaf.pem`)])
  }
  /** Self-signed leaf with extra -addext values. */
  const selfSigned = (name: string, ext: string[]) => {
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', `/CN=${HOST}`, '-addext', `subjectAltName=DNS:${HOST}`,
      ...ext.flatMap((e) => ['-addext', e]), '-keyout', p(`${name}.key`), '-out', p(`${name}.pem`)])
  }
  /** Chain cell: leaf issued by intermediate `int`, file = leaf + the given blocks. */
  const chain = async (name: string, int: string, blocks: string[]) => {
    leaf(name, int)
    await cat(`${name}.pem`, `${name}.leaf.pem`, ...blocks.map((b) => `${b}.pem`))
  }

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'h-rv9-'))
    await fs.writeFile(p('ext.cnf'), EXT)
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', '/CN=rv9-root',
      '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
      '-keyout', p('root.key'), '-out', p('root.pem')])
    ca('int', 'root', 'ca')
    await chain('fullroot', 'int', ['int', 'root'])
    await chain('leafonly', 'int', [])
    // an intermediate with the SAME subject as `int` but another key: the leaf names it as issuer, the signature fails
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=rv9-int', '-keyout', p('intx.key'), '-out', p('intx.csr')])
    ossl(['x509', '-req', '-in', p('intx.csr'), '-CA', p('root.pem'), '-CAkey', p('root.key'), '-set_serial', '77', '-days', '50', '-sha256',
      '-extfile', p('ext.cnf'), '-extensions', 'ca', '-out', p('intx.pem')])
    await chain('wrongint', 'int', ['intx'])
    ca('isha1', 'root', 'ca', { hash: 'sha1' })
    await chain('chainsha1', 'isha1', ['isha1'])
    ca('inoca', 'root', 'noca')
    await chain('chainnoca', 'inoca', ['inoca'])
    ca('iexp', 'root', 'ca', { dates: ['-not_before', '20250101000000Z', '-not_after', '20250201000000Z'] })
    await chain('chainexp', 'iexp', ['iexp'])
    ca('iku', 'root', 'kunosign')
    await chain('chainku', 'iku', ['iku'])
    ca('ieku', 'root', 'ekuclient')
    await chain('chaineku', 'ieku', ['ieku'])
    ca('inc', 'root', 'nc')
    await chain('chainnc', 'inc', ['inc'])
    ca('pl0', 'root', 'pl0')
    ca('sub', 'pl0', 'ca')
    await chain('chainpathlen', 'sub', ['sub', 'pl0'])
    ca('icrit', 'root', 'critx')
    await chain('chaincrit', 'icrit', ['icrit'])
    ca('i1024', 'root', 'ca', { key: ['-newkey', 'rsa:1024'] })
    await chain('chain1024', 'i1024', ['i1024'])
    ca('ik1', 'root', 'ca', { key: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp256k1'] })
    await chain('chaink1', 'ik1', ['ik1'])
    selfSigned('anyeku', ['extendedKeyUsage=anyExtendedKeyUsage'])
    selfSigned('nsclient', ['nsCertType=client'])
    selfSigned('nsserver', ['nsCertType=server'])
    selfSigned('good', [])
  }, 120_000)

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  const check = (name: string) => readOperatorTls(p(`${name}.pem`), p(`${name}.key`), HOST, p('copies'))

  const refused: Array<[string, string]> = [
    ['leaf without its intermediate (cert.pem instead of fullchain.pem)', 'leafonly'],
    ['second block is another intermediate with the issuer name (signature does not verify)', 'wrongint'],
    ['intermediate signed with SHA-1', 'chainsha1'],
    ['intermediate without basicConstraints CA:TRUE', 'chainnoca'],
    ['intermediate outside its validity period', 'chainexp'],
    ['intermediate keyUsage without keyCertSign', 'chainku'],
    ['intermediate EKU clientAuth only', 'chaineku'],
    ['intermediate nameConstraints that exclude the host', 'chainnc'],
    ['pathlen:0 intermediate above a second intermediate', 'chainpathlen'],
    ['intermediate with an unknown critical extension', 'chaincrit'],
    ['RSA-1024 intermediate', 'chain1024'],
    ['secp256k1 intermediate', 'chaink1'],
    ['leaf EKU anyExtendedKeyUsage only (OpenSSL: unsuitable purpose for a server)', 'anyeku'],
    ['leaf nsCertType client only (OpenSSL: unsuitable purpose for a server)', 'nsclient'],
  ]
  it.each(refused)('refuses %s, naming the certificate path', async (_label, name) => {
    const error = await check(name).then(
      () => null,
      (e: unknown) => e
    )
    expect(error, `${name} was accepted`).toBeInstanceOf(ExternalDbConfigError)
    expect(String((error as Error).message)).toContain(p(`${name}.pem`))
  })

  const accepted: Array<[string, string]> = [
    ['self-signed leaf (control)', 'good'],
    ['leaf + intermediate + root, every link valid (control)', 'fullroot'],
    ['leaf with nsCertType server (control)', 'nsserver'],
  ]
  it.each(accepted)('accepts %s', async (_label, name) => {
    await expect(check(name)).resolves.toBeTruthy()
  })
})
