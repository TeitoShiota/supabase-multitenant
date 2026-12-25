// Reviewer acceptance, round 18 (card A). Class: the guard decides from the resolved config what the
// service will see, but the daemon's mount SEMANTICS differ per entry. Cell here: recursion.
// `o: bind` (MS_BIND, no MS_REC) and a service bind with `bind: { recursive: disabled }` are
// NON-recursive: a mount below the source (a host disk mounted at <source>/sub, which the panel's own
// recursive same-path bind does carry) is NOT seen by the service, which reads the directory under it.
// The guard probes the mount below the source, the host sees it, so GUARD says ok while the panel's
// writes into <source>/sub never reach the service.
// Live: ~/.cache/smt-tmp/rev-a/r18/submount.log (o=bind: GUARD ok, panel sees ON_HOST_SUBMOUNT, service
// sees UNDERLYING; o=rbind control: service sees ON_HOST_SUBMOUNT) and submount-svc.log (recursive:
// disabled: GUARD ok, service sees UNDERLYING; default recursive control: service sees the submount).
//
// Do not change the stubs. A non-recursive bind source with any mount below it must be refused.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const pg = () => path.join(dockerDir, 'volumes', 'pg')
const sub = () => path.join(pg(), 'sub')

const volumeConfig = (o: string, device: string) =>
  JSON.stringify({
    services: { db: { volumes: [{ type: 'volume', source: 'pgdata', target: '/var/lib/pg' }] } },
    volumes: { pgdata: { name: 'x_pgdata', driver_opts: { type: 'none', o, device } } },
  })
const serviceConfig = (bind: Record<string, unknown> | undefined) =>
  JSON.stringify({
    services: {
      db: { volumes: [{ type: 'bind', source: pg(), target: '/var/lib/pg', ...(bind ? { bind } : {}) }] },
    },
  })

function mountinfo(extra: string[] = []): string {
  return (
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
      `3 1 8:1 ${data} ${data} rw,relatime - ext4 /dev/sda1 rw`,
      ...extra.map((p, i) => `${10 + i} 3 0:9${i} / ${p} rw,relatime - tmpfs tmpfs rw`),
    ].join('\n') + '\n'
  )
}

// The host sees every directory (the submount is a HOST mount, carried into the panel by its rbind).
function guard(mounts: string, asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir): Promise<HostSees> => {
      asked.push(dir)
      return 'yes'
    },
  }
}
const run = (config: string, g: GuardDeps) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => config, guard: g, warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r18-')))
  data = path.join(root, 'data')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(sub(), { recursive: true })
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r18: a non-recursive bind source with a mount below it is refused', () => {
  for (const o of ['bind', 'ro,bind', 'bind,ro', 'ro,bind,nosuid']) {
    it(`N1 volume o=${JSON.stringify(o)} with a mount at <device>/sub is refused`, async () => {
      await expect(run(volumeConfig(o, pg()), guard(mountinfo([sub()])))).rejects.toBeInstanceOf(DataPathError)
    })
  }

  it('N2 service bind with bind.recursive=disabled and a mount at <source>/sub is refused', async () => {
    await expect(run(serviceConfig({ recursive: 'disabled' }), guard(mountinfo([sub()])))).rejects.toBeInstanceOf(
      DataPathError,
    )
  })

  it('N3 a deeper mount (<source>/a/b) below a non-recursive source is refused too', async () => {
    const deep = path.join(pg(), 'a', 'b')
    fs.mkdirSync(deep, { recursive: true })
    await expect(run(volumeConfig('bind', pg()), guard(mountinfo([deep])))).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: o=rbind with a host mount below the device passes (the service sees the submount)', async () => {
    await expect(run(volumeConfig('rbind', pg()), guard(mountinfo([sub()])))).resolves.toBeUndefined()
  })

  for (const recursive of [undefined, 'enabled', 'readonly', 'writable']) {
    it(`control: service bind recursive=${String(recursive)} with a host mount below passes`, async () => {
      const bind = recursive === undefined ? undefined : { recursive }
      await expect(run(serviceConfig(bind), guard(mountinfo([sub()])))).resolves.toBeUndefined()
    })
  }

  it('control: o=bind with no mount below the device passes', async () => {
    await expect(run(volumeConfig('bind', pg()), guard(mountinfo()))).resolves.toBeUndefined()
  })

  it('control: a mount BESIDE the device (sibling dir) does not refuse o=bind', async () => {
    const sibling = path.join(dockerDir, 'volumes', 'pgx')
    fs.mkdirSync(sibling, { recursive: true })
    await expect(run(volumeConfig('bind', pg()), guard(mountinfo([sibling])))).resolves.toBeUndefined()
  })
})
