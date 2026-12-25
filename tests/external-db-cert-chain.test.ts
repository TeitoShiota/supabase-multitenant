import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { readOperatorTls } from '../src/lib/external-db-apply'
import { ExternalDbConfigError } from '../src/lib/external-db'

/**
 * Card H (#164). Class: "the operator certificate file is served as a CHAIN, and a verify-full
 * client verifies every link of it". One cell per property of a link (issuer, signature, CA flag,
 * keyUsage, extended key usage, nsCertType, critical extensions, name constraints, path length,
 * key, validity, order, root handling). Real certificates from openssl.
 */
describe('operator certificate chain: every link is checked before the pooler is replaced (#164)', () => {
  const HOST = 'db.example.test'
  let root: string
  const p = (name: string) => path.join(root, name)
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args.join(' ')}: ${r.stderr}`)
  }
  let serial = 1000
  const cat = async (out: string, ...parts: string[]) =>
    fs.writeFile(p(out), Buffer.concat(await Promise.all(parts.map((part) => fs.readFile(p(`${part}.pem`))))))

  /** A certificate `name` signed by `issuer` (a name with .pem/.key), with extension lines `ext`. */
  const issue = async (
    name: string,
    issuer: string,
    ext: string[],
    o: { subject?: string; key?: string[]; hash?: string; dates?: string[] } = {}
  ) => {
    await fs.writeFile(p(`${name}.ext`), [...ext, ''].join('\n'))
    ossl(['req', '-new', ...(o.key ?? ['-newkey', 'rsa:2048']), '-nodes', '-subj', o.subject ?? `/CN=cc-${name}`, '-keyout', p(`${name}.key`), '-out', p(`${name}.csr`)])
    ossl(['x509', '-req', '-in', p(`${name}.csr`), '-CA', p(`${issuer}.pem`), '-CAkey', p(`${issuer}.key`), '-set_serial', String(serial++),
      ...(o.dates ?? ['-days', '40']), `-${o.hash ?? 'sha256'}`, '-extfile', p(`${name}.ext`), '-out', p(`${name}.pem`)])
  }
  const CA = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  const LEAF = ['basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature', 'extendedKeyUsage=serverAuth', `subjectAltName=DNS:${HOST}`, 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  /** The cell: leaf issued by `int` (its key is the pair), file = leaf + the listed blocks. */
  const cell = async (name: string, int: string, blocks: string[], leafExt = LEAF) => {
    await issue(`${name}-leaf`, int, leafExt, { subject: `/CN=${HOST}` })
    await cat(`${name}.chain`, `${name}-leaf`, ...blocks)
    await fs.copyFile(p(`${name}-leaf.key`), p(`${name}.chain.key`))
  }

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'h-cc-'))
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', '/CN=cc-root', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', p('root.key'), '-out', p('root.pem')])
    // a root that signed itself with SHA-1: clients never verify a root's own signature
    ossl(['req', '-x509', '-sha1', '-newkey', 'rsa:2048', '-nodes', '-days', '60', '-subj', '/CN=cc-root1', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', p('root1.key'), '-out', p('root1.pem')])
    await issue('int', 'root', CA)
    await issue('int1', 'root1', CA)

    // accepted shapes
    await cell('okint', 'int', ['int']) // root omitted, as a fullchain.pem from a public CA
    await cell('okroot', 'int', ['int', 'root'])
    await cell('oksha1root', 'int1', ['int1', 'root1'])
    await issue('pl1', 'root', ['basicConstraints=critical,CA:TRUE,pathlen:1', 'keyUsage=critical,keyCertSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid'])
    await issue('sub', 'pl1', CA)
    await cell('okpathlen1', 'sub', ['sub', 'pl1'])
    await issue('pl0', 'root', ['basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid'])
    await cell('okpathlen0', 'pl0', ['pl0'])
    await issue('nokeyusage', 'root', ['basicConstraints=critical,CA:TRUE', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid'])
    await cell('okcanoku', 'nokeyusage', ['nokeyusage'])
    await issue('ieku', 'root', [...CA, 'extendedKeyUsage=serverAuth,clientAuth'])
    await cell('okcaeku', 'ieku', ['ieku'])
    await issue('p384', 'root', CA, { key: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1'] })
    await cell('okp384', 'p384', ['p384'])
    await issue('ncok1', 'root', [...CA, 'nameConstraints=critical,permitted;DNS:example.test'])
    await cell('okncpermitted', 'ncok1', ['ncok1'])
    await issue('ncok2', 'root', [...CA, 'nameConstraints=critical,permitted;DNS:.example.test'])
    await cell('okncdot', 'ncok2', ['ncok2'])
    await issue('ncok3', 'root', [...CA, 'nameConstraints=critical,excluded;DNS:other.test'])
    await cell('okncexcluded', 'ncok3', ['ncok3'])
    await issue('nssslca', 'root', [...CA, 'nsCertType=sslCA'])
    await cell('oknsca', 'nssslca', ['nssslca'])
    await cell('oknsboth', 'int', ['int'], [...LEAF, 'nsCertType=client,server'])

    // refused shapes
    await cell('leafonly', 'int', [])
    await cat('reversed.chain', 'okint-leaf', 'root', 'int')
    await fs.copyFile(p('okint-leaf.key'), p('reversed.chain.key'))
    await cat('dup.chain', 'okint-leaf', 'okint-leaf', 'int')
    await fs.copyFile(p('okint-leaf.key'), p('dup.chain.key'))
    await cat('strangers.chain', 'okint-leaf', 'okpathlen0-leaf')
    await fs.copyFile(p('okint-leaf.key'), p('strangers.chain.key'))
    await cat('skipint.chain', 'okint-leaf', 'root') // int missing: root did not sign the leaf
    await fs.copyFile(p('okint-leaf.key'), p('skipint.chain.key'))
    await cat('afterroot.chain', 'okint-leaf', 'int', 'root', 'int')
    await fs.copyFile(p('okint-leaf.key'), p('afterroot.chain.key'))
    await issue('anyeku', 'root', [...CA, 'extendedKeyUsage=anyExtendedKeyUsage'])
    await cell('caanyeku', 'anyeku', ['anyeku'])
    await issue('nsnoca', 'root', [...CA, 'nsCertType=client,server'])
    await cell('cansnoca', 'nsnoca', ['nsnoca'])
    await issue('nsfuture', 'root', CA, { dates: ['-not_before', '20990101000000Z', '-not_after', '21000101000000Z'] })
    await cell('cafuture', 'nsfuture', ['nsfuture'])
    await issue('ncex1', 'root', [...CA, 'nameConstraints=critical,excluded;DNS:example.test'])
    await cell('ncexcluded', 'ncex1', ['ncex1'])
    await issue('ncex2', 'root', [...CA, 'nameConstraints=critical,excluded;DNS:.example.test'])
    await cell('ncexcludeddot', 'ncex2', ['ncex2'])
    await issue('ncdot', 'root', [...CA, 'nameConstraints=critical,permitted;DNS:.db.example.test'])
    await cell('ncpermitteddot', 'ncdot', ['ncdot'])
    await issue('ncmail', 'root', [...CA, 'nameConstraints=critical,permitted;email:example.test'])
    await cell('ncemail', 'ncmail', ['ncmail'])
    await issue('ncnone', 'root', [...CA, 'nameConstraints=critical,permitted;DNS:example.test,permitted;DNS:other.test'])
    await cell('ncsecondlevel', 'ncnone', ['ncnone', 'root'])
    await issue('ncouter', 'root', [...CA, 'nameConstraints=critical,permitted;DNS:other.test'])
    await issue('ncinner', 'ncouter', CA)
    await cell('ncouterblocks', 'ncinner', ['ncinner', 'ncouter'])
    await issue('pl0above', 'root', ['basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid'])
    await issue('subbelow', 'pl0above', CA)
    await cell('pathlenexceeded', 'subbelow', ['subbelow', 'pl0above', 'root'])
    await issue('p521', 'root', CA, { key: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp521r1'] })
    await cell('cap521', 'p521', ['p521'])
    await issue('leafsigned', 'root', ['basicConstraints=critical,CA:FALSE', 'keyUsage=critical,keyCertSign,cRLSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid'])
    await cell('cafalse', 'leafsigned', ['leafsigned'])
    await issue('sha384', 'root', CA, { hash: 'sha384' })
    await cell('oksha384', 'sha384', ['sha384'])
  }, 180_000)

  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  const file = (name: string) => (name.includes('.chain') ? p(name) : p(`${name}.chain`))
  const check = (name: string) => readOperatorTls(file(name), `${file(name)}.key`, HOST, p('copies'))

  /** Ground truth for libpq: what OpenSSL says about the leaf with the file's other blocks as intermediates. */
  const LEAF_OF: Record<string, string> = {
    reversed: 'okint-leaf', dup: 'okint-leaf', strangers: 'okint-leaf', skipint: 'okint-leaf', afterroot: 'okint-leaf',
  }
  const opensslAccepts = (name: string) => {
    const leafFile = p(`${LEAF_OF[name] ?? `${name}-leaf`}.pem`)
    const r = spawnSync(
      'openssl',
      ['verify', '-purpose', 'sslserver', '-verify_hostname', HOST, '-CAfile', p('anchors.pem'), '-untrusted', file(name), leafFile],
      { encoding: 'utf8' }
    )
    return r.status === 0
  }
  beforeAll(async () => {
    await cat('anchors.pem', 'root', 'root1')
  })

  const accepted = [
    'okint', 'okroot', 'oksha1root', 'okpathlen1', 'okpathlen0', 'okcanoku', 'okcaeku', 'okp384', 'okncpermitted', 'okncdot', 'okncexcluded',
    'oknsca', 'oknsboth', 'oksha384', 'ncsecondlevel',
    // Round 10: the verdict on the path is OpenSSL's own (each cell is cross-checked with it below), so
    // shapes it accepts are accepted: blocks in another order, the leaf repeated, a block after the
    // root, an intermediate whose nsCertType lacks sslCA and an email name constraint.
    'reversed', 'dup', 'afterroot', 'cansnoca', 'ncemail',
  ]
  it.each(accepted)('accepts %s', async (name) => {
    await expect(check(name)).resolves.toBeTruthy()
    expect(opensslAccepts(name), `openssl refuses ${name}`).toBe(true)
  })

  const refused: Array<[string, string]> = [
    ['a leaf alone that is not self-signed', 'leafonly'],
    ['a second certificate that did not issue the leaf', 'strangers'],
    ['an intermediate missing between the leaf and the root', 'skipint'],
    ['an intermediate whose EKU is anyExtendedKeyUsage only', 'caanyeku'],
    ['an intermediate that is not yet valid', 'cafuture'],
    ['name constraints excluding the host exactly', 'ncexcluded'],
    ['name constraints excluding the host as a subdomain of its domain', 'ncexcludeddot'],
    ['name constraints permitting only subdomains of the host itself', 'ncpermitteddot'],
    ['an outer intermediate whose name constraints exclude the host', 'ncouterblocks'],
    ['a path length constraint exceeded by the intermediates below', 'pathlenexceeded'],
    ['a P-521 intermediate', 'cap521'],
    ['an intermediate with CA:FALSE', 'cafalse'],
  ]
  it.each(refused)('refuses %s, naming the certificate path', async (_label, name) => {
    const error = await check(name).then(
      () => null,
      (e: unknown) => e
    )
    expect(error, `${name} was accepted`).toBeInstanceOf(ExternalDbConfigError)
    expect(String((error as Error).message)).toContain(file(name))
    expect(String((error as Error).message)).not.toContain('BEGIN')
  })
})
