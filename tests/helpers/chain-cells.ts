import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'

/**
 * Real certificate files in the shapes a certificate authority or a common tool produces, for the
 * live run against the pooler (review round 10, item 2). Every cell is leaf-first and has the leaf's
 * key at `<cell>.key`. `root.pem` is the private root a client trusts; `oldroot.pem` is an older root
 * that cross-signed the same key and name (`rootx.pem`).
 */
export const CHAIN_CELLS = ['ordered', 'swapped', 'critpol', 'cross', 'crossonly', 'ncbr', 'dupint', 'extraca'] as const
export type ChainCell = (typeof CHAIN_CELLS)[number]

export function writeChainCellsSync(dir: string, host: string): void {
  const at = (file: string) => path.join(dir, file)
  const ossl = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args[0]}: ${r.stderr}`)
  }
  const CA = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign', 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid']
  writeFileSync(
    at('cells.ext'),
    [
      '[ca]', ...CA,
      '[capol]', ...CA, 'certificatePolicies=critical,2.23.140.1.2.1',
      '[canc]', ...CA, `nameConstraints=critical,permitted;DNS:${host},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0`,
      '[leaf]', 'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment', 'extendedKeyUsage=serverAuth',
      `subjectAltName=DNS:${host}`, 'subjectKeyIdentifier=hash', 'authorityKeyIdentifier=keyid',
      '',
    ].join('\n')
  )
  let serial = 7000
  const root = ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign']
  const selfSigned = (name: string) =>
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '20', '-subj', `/CN=cc-${name}`, ...root.flatMap((e) => ['-addext', e]), '-keyout', at(`${name}.key`), '-out', at(`${name}.pem`)])
  const sign = (name: string, issuer: string, section: string, out: string) =>
    ossl(['x509', '-req', '-in', at(`${name}.csr`), '-CA', at(`${issuer}.pem`), '-CAkey', at(`${issuer}.key`), '-set_serial', String(serial++), '-days', '10', '-sha256',
      '-extfile', at('cells.ext'), '-extensions', section, '-out', at(out)])
  const request = (name: string, subject: string) =>
    ossl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', subject, '-keyout', at(`${name}.key`), '-out', at(`${name}.csr`)])
  const ca = (name: string, issuer: string, section: string) => {
    request(name, `/CN=cc-${name}`)
    sign(name, issuer, section, `${name}.pem`)
  }
  const leaf = (name: string, issuer: string) => {
    request(name, `/CN=${host}`)
    sign(name, issuer, 'leaf', `${name}.leaf.pem`)
  }
  const cell = (name: string, leafName: string, blocks: string[]) => {
    const parts = [`${leafName}.leaf.pem`, ...blocks.map((b) => `${b}.pem`)]
    writeFileSync(at(`${name}.crt`), Buffer.concat(parts.map((part) => readFileSync(at(part)))))
    writeFileSync(at(`${name}.key`), readFileSync(at(`${leafName}.key`)))
  }
  selfSigned('root')
  selfSigned('oldroot')
  // the same root key and name, cross-signed by the older root
  ossl(['req', '-new', '-key', at('root.key'), '-subj', '/CN=cc-root', '-out', at('rootx.csr')])
  sign('rootx', 'oldroot', 'ca', 'rootx.pem')
  ca('int1', 'root', 'ca')
  ca('int2', 'int1', 'ca')
  leaf('l2', 'int2')
  cell('ordered', 'l2', ['int2', 'int1'])
  cell('swapped', 'l2', ['int1', 'int2'])
  cell('dupint', 'l2', ['int2', 'int2', 'int1'])
  ca('intpol', 'root', 'capol')
  leaf('lp', 'intpol')
  cell('critpol', 'lp', ['intpol'])
  ca('intc', 'root', 'ca')
  leaf('lc', 'intc')
  cell('cross', 'lc', ['intc', 'root', 'rootx'])
  cell('crossonly', 'lc', ['intc', 'rootx'])
  cell('extraca', 'lc', ['intc', 'root', 'oldroot'])
  ca('intnc', 'root', 'canc')
  leaf('ln', 'intnc')
  cell('ncbr', 'ln', ['intnc'])
}
