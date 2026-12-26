import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'

/**
 * A real two-certificate chain for tests: a CA and a leaf for `host` it issued. Writes
 * `<name>.crt` (leaf first, then the CA, like a fullchain.pem) and `<name>.key` (the leaf's key)
 * into `dir`, and returns the paths.
 */
export function writeIssuedChainSync(dir: string, name: string, host = 'db.example.test'): { cert: string; key: string } {
  const at = (file: string) => path.join(dir, file)
  const run = (args: string[]) => {
    const r = spawnSync('openssl', args, { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(`openssl ${args[0]}: ${r.stderr}`)
  }
  writeFileSync(
    at(`${name}-leaf.ext`),
    `basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${host}\nauthorityKeyIdentifier=keyid\n`
  )
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', `/CN=${name}-ca`, '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash', '-keyout', at(`${name}-ca.key`), '-out', at(`${name}-ca.pem`)])
  run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${host}`, '-keyout', at(`${name}.key`), '-out', at(`${name}.csr`)])
  run(['x509', '-req', '-in', at(`${name}.csr`), '-CA', at(`${name}-ca.pem`), '-CAkey', at(`${name}-ca.key`), '-set_serial', '4242', '-days', '20',
    '-sha256', '-extfile', at(`${name}-leaf.ext`), '-out', at(`${name}-leaf.pem`)])
  writeFileSync(at(`${name}.crt`), Buffer.concat([readFileSync(at(`${name}-leaf.pem`)), readFileSync(at(`${name}-ca.pem`))]))
  return { cert: at(`${name}.crt`), key: at(`${name}.key`) }
}

export async function writeIssuedChain(dir: string, name: string, host = 'db.example.test'): Promise<{ cert: string; key: string }> {
  return writeIssuedChainSync(dir, name, host)
}
