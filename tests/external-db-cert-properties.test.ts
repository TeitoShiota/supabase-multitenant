import { spawnSync } from 'node:child_process'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { writeIssuedChain } from './helpers/cert-chain'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { readOperatorTls } from '../src/lib/external-db-apply'

/**
 * Card H (#164), round 8 finding T'. Class: "the certificate allow-list covers only some of the
 * properties a client checks". The set is: signature, key type/size/curve, subjectAltName match,
 * critical extensions, keyUsage, extendedKeyUsage, every chain block. One cell per member of each set,
 * both the shapes that must pass and the ones that must be refused, against the check itself.
 */
describe('operator certificate: every property a client checks (#164, round 8)', () => {
  let root: string
  const HOST = 'db.example.test'
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr)
  }
  const gen = (name: string, o: { key?: string[]; ext?: string[]; san?: string | null; cn?: string; hash?: string } = {}) => {
    const san = o.san === undefined ? `DNS:${HOST}` : o.san
    ossl([
      'req', '-x509', ...(o.key ?? ['-newkey', 'rsa:2048']), '-nodes', '-days', '30', '-subj', `/CN=${o.cn ?? HOST}`,
      ...(o.hash ? [`-${o.hash}`] : []),
      ...(san === null ? [] : ['-addext', `subjectAltName=${san}`]),
      ...(o.ext ?? []).flatMap((e) => ['-addext', e]),
      '-keyout', path.join(root, `${name}.key`), '-out', path.join(root, `${name}.crt`),
    ])
    return { cert: path.join(root, `${name}.crt`), key: path.join(root, `${name}.key`) }
  }
  const ec = (curve: string) => ['-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${curve}`]
  const check = (p: { cert: string; key: string }, host = HOST) => readOperatorTls(p.cert, p.key, host, path.join(root, 'pooler'))

  beforeAll(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'ext-db-props-'))
  })
  afterAll(async () => {
    await fs.rm(root, { recursive: true, force: true })
  })

  interface Cell {
    label: string
    make: () => { cert: string; key: string } | Promise<{ cert: string; key: string }>
    /** Host name the certificate is checked for (default db.example.test). */
    host?: string
    /** Text the refusal must contain. */
    hint?: string
  }

  const accepted: Cell[] = [
    { label: 'RSA 2048', make: () => gen('a1') },
    { label: 'RSA 3072, SHA-384', make: () => gen('a2', { key: ['-newkey', 'rsa:3072'], hash: 'sha384' }) },
    { label: 'EC P-256', make: () => gen('a3', { key: ec('P-256') }) },
    { label: 'EC P-384, SHA-512', make: () => gen('a4', { key: ec('P-384'), hash: 'sha512' }) },
    { label: 'SAN with several entries, one of them the host', make: () => gen('a5', { san: 'DNS:other.example.test,DNS:db.example.test,IP:10.0.0.1' }) },
    { label: 'SAN in upper case (names compare without case)', make: () => gen('a6', { san: 'DNS:DB.Example.TEST' }) },
    { label: 'full-label wildcard', make: () => gen('a7', { san: 'DNS:*.example.test' }) },
    { label: 'EKU serverAuth', make: () => gen('a8', { ext: ['extendedKeyUsage=serverAuth'] }) },
    { label: 'EKU serverAuth + clientAuth', make: () => gen('a9', { ext: ['extendedKeyUsage=serverAuth,clientAuth'] }) },
    { label: 'keyUsage digitalSignature only (critical)', make: () => gen('a11', { ext: ['keyUsage=critical,digitalSignature'] }) },
    { label: 'keyUsage digitalSignature + keyEncipherment + keyAgreement', make: () => gen('a12', { ext: ['keyUsage=digitalSignature,keyEncipherment,keyAgreement'] }) },
    { label: 'critical basicConstraints CA:false', make: () => gen('a13', { ext: ['basicConstraints=critical,CA:false'] }) },
    { label: 'an unknown NON-critical extension', make: () => gen('a14', { ext: ['1.2.3.4.5.6.7=DER:05:00'] }) },
    {
      label: 'a chain of two valid certificates, leaf first',
      make: () => writeIssuedChain(root, 'a15'),
    },
  ]

  const refused: Cell[] = [
    // OpenSSL (libpq) judges a server by the SSL server purpose: anyExtendedKeyUsage alone fails it
    { label: 'EKU anyExtendedKeyUsage only', make: () => gen('a10', { ext: ['extendedKeyUsage=anyExtendedKeyUsage'] }), hint: 'serverAuth' },
    { label: 'no subjectAltName, host in the CN', make: () => gen('r1', { san: null }), hint: 'subjectAltName' },
    { label: 'SAN for another name only', make: () => gen('r2', { san: 'DNS:other.example.test' }), hint: 'not valid for' },
    { label: 'SAN email entry equal to the host', make: () => gen('r3', { san: `email:root@${HOST}` }), hint: 'not valid for' },
    { label: 'SAN URI entry containing the host', make: () => gen('r4', { san: `URI:https://${HOST}/` }), hint: 'not valid for' },
    { label: 'partial wildcard d*', make: () => gen('r5', { san: 'DNS:d*.example.test' }), hint: 'not valid for' },
    { label: 'partial wildcard *b', make: () => gen('r6', { san: 'DNS:*b.example.test' }), hint: 'not valid for' },
    { label: 'wildcard in a later label', make: () => gen('r7', { san: 'DNS:db.*.test' }), hint: 'not valid for' },
    { label: 'wildcard one level too deep', make: () => gen('r8', { san: 'DNS:*.example.test' }), host: 'a.db.example.test', hint: 'not valid for' },
    { label: 'wildcard covering a whole public suffix', make: () => gen('r9', { san: 'DNS:*.test' }), host: 'example.test', hint: 'not valid for' },
    { label: 'bare wildcard', make: () => gen('r10', { san: 'DNS:*' }), host: 'example.test', hint: 'not valid for' },
    { label: 'EKU clientAuth only', make: () => gen('r11', { ext: ['extendedKeyUsage=clientAuth'] }), hint: 'extended key usage' },
    { label: 'EKU codeSigning only', make: () => gen('r12', { ext: ['extendedKeyUsage=codeSigning'] }), hint: 'extended key usage' },
    { label: 'an unknown critical extension', make: () => gen('r13', { ext: ['1.2.3.4.5.6.7=critical,DER:05:00'] }), hint: 'critical extension' },
    { label: 'keyUsage keyCertSign only', make: () => gen('r14', { ext: ['keyUsage=critical,keyCertSign'] }), hint: 'keyUsage' },
    { label: 'keyUsage keyEncipherment only (no signature)', make: () => gen('r15', { ext: ['keyUsage=keyEncipherment'] }), hint: 'keyUsage' },
    { label: 'keyUsage cRLSign only', make: () => gen('r16', { ext: ['keyUsage=cRLSign'] }), hint: 'keyUsage' },
    { label: 'secp256k1', make: () => gen('r17', { key: ec('secp256k1') }), hint: 'key that clients refuse' },
    { label: 'brainpoolP256r1', make: () => gen('r18', { key: ec('brainpoolP256r1') }), hint: 'key that clients refuse' },
    { label: 'P-521', make: () => gen('r19', { key: ec('P-521') }), hint: 'key that clients refuse' },
    { label: 'Ed25519', make: () => gen('r20', { key: ['-newkey', 'ed25519'] }), hint: 'refuse' },
    { label: 'Ed448', make: () => gen('r21', { key: ['-newkey', 'ed448'] }), hint: 'refuse' },
    { label: 'RSA 1024', make: () => gen('r22', { key: ['-newkey', 'rsa:1024'] }), hint: 'key that clients refuse' },
    { label: 'RSA 1536', make: () => gen('r23', { key: ['-newkey', 'rsa:1536'] }), hint: 'key that clients refuse' },
    { label: 'SHA-1 signature', make: () => gen('r24', { hash: 'sha1' }), hint: 'signature algorithm' },
    {
      label: 'second chain block is not a certificate',
      make: async () => {
        const p = gen('r25')
        await fs.appendFile(p.cert, '-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n')
        return p
      },
      hint: 'not a certificate',
    },
    {
      label: 'second chain block is empty',
      make: async () => {
        const p = gen('r26')
        await fs.appendFile(p.cert, '-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n')
        return p
      },
      hint: 'not a certificate',
    },
    {
      label: 'second chain block is a truncated certificate',
      make: async () => {
        const p = gen('r27')
        const other = (await fs.readFile(gen('r27o').cert, 'utf8')).split('\n')
        await fs.appendFile(p.cert, other.slice(0, 4).join('\n') + '\n-----END CERTIFICATE-----\n')
        return p
      },
      hint: 'not a certificate',
    },
  ]

  it.each(accepted)('accepts $label', async ({ make, host }) => {
    await expect(check(await make(), host)).resolves.toBeTruthy()
  })

  it.each(refused)('refuses $label, naming the certificate', async ({ make, host, hint }) => {
    const p = await make()
    await expect(check(p, host)).rejects.toThrow(p.cert)
    if (hint) await expect(check(p, host)).rejects.toThrow(new RegExp(hint, 'i'))
  })

  it('an IP host needs an IP SAN: a DNS SAN with the same digits does not count', async () => {
    const dns = gen('ip1', { san: 'DNS:10.0.0.5' })
    await expect(check(dns, '10.0.0.5')).rejects.toThrow(dns.cert)
    const ip = gen('ip2', { san: 'IP:10.0.0.5' })
    await expect(check(ip, '10.0.0.5')).resolves.toBeTruthy()
  })

  it('the refusal never carries key or certificate content', async () => {
    const p = gen('leak', { key: ec('secp256k1') })
    const body = (await fs.readFile(p.key, 'utf8')).split('\n')[1]
    const err = await check(p).catch((e: Error) => e.message)
    expect(String(err)).not.toContain(body)
  })
})
