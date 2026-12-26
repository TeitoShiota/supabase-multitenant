// Reviewer acceptance, round 19 (card A). Class (r17/r18 continued): which entries of the resolved
// config make the daemon mount a host path into a service. Cell here: `volumes_from`.
// `volumes_from: [container:<name>]` (and `<service>`) gives the service every mount of another
// container. A container outside the project can bind any host path, including the very bind source
// the panel writes into, while the panel has its own mount there. The guard never looks at
// `volumes_from`, so it probes nothing and says ok.
// Live: ~/.cache/smt-tmp/rev-a/r19/live-volfrom.log (V1: service `volumes_from: container:<helper>`,
// helper binds <docker>/volumes/pg, panel tmpfs at that dir -> GUARD ok, panel sees PANELOBJ,
// service sees HOSTFILE; V0 control, the same bind written in the service: refused).
//
// Do not change the stubs. A `volumes_from` entry must be refused (or its mounts proven), never skipped.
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

function mountinfo(extra: string[] = []): string {
  return (
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
      `3 1 8:1 ${data} ${data} rw,relatime - ext4 /dev/sda1 rw`,
      ...extra.map((p, i) => `${10 + i} 3 0:9${i} / ${p} rw,relatime - tmpfs tmpfs rw`),
    ].join('\n') + '\n'
  )
}

// The host sees every directory except what sits under the panel's own tmpfs.
function guard(mounts: string, own: string[] = [], asked: string[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: data },
    exists: (p) => p === '/.dockerenv',
    readFile: (p) => (p === '/proc/self/mountinfo' ? mounts : ''),
    hostSees: async (dir): Promise<HostSees> => {
      asked.push(dir)
      return own.some((m) => dir === m || dir.startsWith(m + '/')) ? 'no' : 'yes'
    },
    inspectVolume: async () => null,
  }
}
const run = (config: unknown, g: GuardDeps) =>
  assertComposeBinds(dockerDir, ENV, { run: async () => JSON.stringify(config), guard: g, warn: quiet })

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r19-')))
  data = path.join(root, 'data')
  dockerDir = path.join(data, 'projects', 'acme', 'docker')
  fs.mkdirSync(pg(), { recursive: true })
})
afterEach(() => fs.rmSync(root, { recursive: true, force: true }))

describe('r19: volumes_from is not skipped', () => {
  for (const entry of ['container:helper', 'container:helper:ro', 'container:helper:rw']) {
    it(`V1 volumes_from ${JSON.stringify(entry)} with an own tmpfs at the source is refused`, async () => {
      const config = { services: { db: { image: 'alpine', volumes_from: [entry] } } }
      await expect(run(config, guard(mountinfo([pg()]), [pg()]))).rejects.toBeInstanceOf(DataPathError)
    })
  }

  it('control: volumes_from another service is covered, because that service binds are checked', async () => {
    const config = {
      services: {
        db: { image: 'alpine', volumes_from: ['other'] },
        other: { image: 'alpine', volumes: [{ type: 'bind', source: pg(), target: '/var/lib/pg' }] },
      },
    }
    await expect(run(config, guard(mountinfo([pg()]), [pg()]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: the same bind written directly in the service is refused', async () => {
    const config = { services: { db: { image: 'alpine', volumes: [{ type: 'bind', source: pg(), target: '/var/lib/pg' }] } } }
    await expect(run(config, guard(mountinfo([pg()]), [pg()]))).rejects.toBeInstanceOf(DataPathError)
  })

  it('control: a service without volumes_from or binds passes', async () => {
    const config = { services: { db: { image: 'alpine' } } }
    await expect(run(config, guard(mountinfo()))).resolves.toBeUndefined()
  })
})
