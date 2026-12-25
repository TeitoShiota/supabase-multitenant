// Reviewer acceptance, round 17 (card A). Class: recognising which resolved-config entries the daemon
// BINDS from the host. bindSourcesFromConfig() takes a top-level volume's `driver_opts.device` only when
// one `o` token is exactly "bind". Docker's local driver (moby/sys/mount flags) also binds for "rbind"
// (MS_BIND|MS_REC), so `o: rbind`, `o: "ro,rbind"` ... are never probed: an own tmpfs at the device dir
// gives GUARD ok while the service reads the host's directory.
// Live: ~/.cache/smt-tmp/rev-a/r17/live-r17-rbind.log (o=bind + own tmpfs: refused; o=rbind, rbind,ro,
// ro,rbind + own tmpfs: GUARD ok, the panel sees `panelobj`, the service sees only `obj`).
//
// Do not change the stubs. A device is a bind source whenever the daemon would bind-mount it.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { assertComposeBinds, bindSourcesFromConfig } from '../src/lib/compose-binds'
import { DataPathError, type GuardDeps, type HostSees } from '../src/lib/data-path-guard'

let root: string
let data: string
let dockerDir: string

const ENV = {} as NodeJS.ProcessEnv
const quiet = () => undefined
const volumeConfig = (o: string, device: string) =>
  JSON.stringify({
    services: { db: { volumes: [{ type: 'volume', source: 'pgdata', target: '/var/lib/pg' }] } },
    volumes: { pgdata: { name: 'x_pgdata', driver_opts: { type: 'none', o, device } } },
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

function guard(hostView: (dir: string) => HostSees, mounts = mountinfo(), asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir) => {
      asked.push(dir)
      return hostView(dir)
    },
  }
}
const sees = (...hidden: string[]) => (dir: string): HostSees =>
  hidden.some((h) => dir === h || dir.startsWith(`${h}/`)) ? 'no' : 'yes'
const pg = () => path.join(dockerDir, 'volumes', 'pg')
const call = (o: string, g: GuardDeps, device = pg()) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => volumeConfig(o, device), guard: g, warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r17-')))
  data = path.join(root, 'data')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(pg(), { recursive: true })
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r17: every local-driver option set the daemon bind-mounts counts as a bind source', () => {
  it('control: o=bind with an own tmpfs at the device the host does not see is refused', async () => {
    await expect(call('bind', guard(sees(pg()), mountinfo([pg()])))).rejects.toBeInstanceOf(DataPathError)
  })

  for (const o of ['rbind', 'ro,rbind', 'rbind,ro', 'rw,rbind,nosuid']) {
    it(`R1 o=${JSON.stringify(o)}: the device is a bind source`, () => {
      expect(bindSourcesFromConfig(JSON.parse(volumeConfig(o, '/srv/pg')))).toContain('/srv/pg')
    })
    it(`R1 o=${JSON.stringify(o)} with an own tmpfs at the device the host does not see is refused`, async () => {
      const asked: string[] = []
      await expect(call(o, guard(sees(pg()), mountinfo([pg()]), asked))).rejects.toBeInstanceOf(DataPathError)
      expect(asked).toContain(pg())
    })
  }

  it('R1 o=rbind with a relative device is refused (the daemon resolves it against its own cwd)', async () => {
    await expect(call('rbind', guard(() => 'yes'), './volumes/pg')).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: an nfs volume (o=addr=...,nfsvers=4) is not a bind source', () => {
    expect(bindSourcesFromConfig(JSON.parse(volumeConfig('addr=10.0.0.9,nfsvers=4', ':/export')))).not.toContain(':/export')
  })

  it('control: o=rbind with a device the host sees passes', async () => {
    await expect(call('rbind', guard(() => 'yes'))).resolves.toBeUndefined()
  })
})
