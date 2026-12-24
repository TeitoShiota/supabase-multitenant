/**
 * Reviewer acceptance, round 7.
 *
 * 1. fbc82fd lets "identity proven" skip the bind source comparison when the own id comes from
 *    Docker's containers/<id>/ files. But findSelfContainer takes the FIRST of /etc/hostname,
 *    /etc/hosts, /etc/resolv.conf whose field 4 is under containers/<64hex>/, and a user bind of
 *    another container's file (`-v /var/lib/docker/containers/<other>/hostname:/etc/hostname:ro`)
 *    looks exactly like Docker's own line. The guard then inspects the OTHER container, finds it
 *    in the list with no sharer, calls identity proven, and passes a WRONG panel whose DATA_PATH
 *    bind comes from another directory. 36d6148 refused it (source check); fbc82fd says ok.
 *    Reproduced live on Docker 29.10.2 (rev-a/r7/live-r7-p1.log, P1a ok, P1b control mismatch;
 *    live-r7-p1c.log: P1c binds ALL THREE files from the other container and is still ok, so
 *    "the three files must agree" is not a fix). Mount files are not identity proof. Required:
 *    skip the source comparison only on a proof the panel cannot forge with a bind, e.g. write a
 *    random nonce file into DATA_PATH and check that the inspected container sees it at the same
 *    path (`HEAD /containers/<id>/archive?path=<DATA_PATH>/<nonce>` → 200; checked live: 200 for a
 *    symlinked DATA_PATH, 404 for another dir). Otherwise keep the fail-closed source check.
 *    You may add an optional dep to the `deps()` helper below for such a check; keep the assertions.
 *
 * 2. The container list is read with the same 4 MiB cap as the inspect answer. A compose container
 *    is ~2.5 KB in `GET /containers/json` (labels, networks, ports), so a host with ~1700 running
 *    containers (~190 Supabase projects of 9 containers) exceeds it. On Docker 29 (no UpperDir)
 *    every check then ends `unverified` and ALL compose calls of a correct panel are blocked.
 *    Required: a correct panel on a large host is ok (e.g. a much larger cap for the list, or a
 *    streaming parse that keeps only Id/Names/HostConfig.NetworkMode).
 */
import { afterEach, describe, expect, it } from 'vitest'
import * as fs from 'fs'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'

import { checkDataPath, dockerList, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const OTHER = 'b'.repeat(64)
const DATA = '/srv/smt'
const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const dockerFile = (n: number, id: string, f: string) => `${n} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })

type Listed = { Id: string; Names?: string[]; HostConfig?: { NetworkMode?: string } }
const both: Listed[] = [
  { Id: OTHER, Names: ['/other'], HostConfig: { NetworkMode: 'bridge' } },
  { Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } },
]

function deps(mountinfo: string, answers: Record<string, InspectedContainer>, list: () => Promise<unknown>, hostname = 'panel'): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => hostname,
    inspect: async (id: string) => {
      const a = answers[id] ?? Object.values(answers).find((x) => x.Id?.startsWith(id))
      if (!a) throw new Error(`no such container: ${id}`)
      return a
    },
    listContainers: list,
    // the daemon finds our nonce file only in the container that really is this one
    visibleToDaemon: async (id: string) => id === SELF,
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('R7-1: another container\'s Docker file bound over /etc/* is no identity proof', () => {
  // The OTHER container mounts DATA_PATH same-path; this (wrong) panel has it from another directory.
  const answers: Record<string, InspectedContainer> = {
    [OTHER]: { Id: OTHER, Name: '/other', Mounts: [bind(DATA, DATA)] },
    [SELF]: { Id: SELF, Name: '/panel', Mounts: [bind('/mnt/b/other', DATA), bind(`/var/lib/docker/containers/${OTHER}/hostname`, '/etc/hostname')] },
  }
  const wrongData = (root: string, dev = '8:1', fsdev = '/dev/sda1') => `51 30 ${dev} ${root} ${DATA} rw - ext4 ${fsdev} rw`

  it('foreign /etc/hostname, own hosts + resolv.conf, bind from another dir on the same fs: not ok', async () => {
    const mi = [rootNoUpper, dockerFile(40, OTHER, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf'), wrongData('/mnt/b/other')].join('\n')
    expect((await checkDataPath(deps(mi, answers, async () => both))).status).not.toBe('ok')
  })

  it('foreign /etc/hostname, bind from the root of another disk: not ok', async () => {
    const mi = [rootNoUpper, dockerFile(40, OTHER, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf'), wrongData('/', '8:17', '/dev/sdb1')].join('\n')
    expect((await checkDataPath(deps(mi, answers, async () => both))).status).not.toBe('ok')
  })

  it('foreign /etc/hostname, own resolv.conf only (hosts overridden by the operator): not ok', async () => {
    const mi = [
      rootNoUpper,
      dockerFile(40, OTHER, 'hostname'),
      '41 30 8:1 /opt/panel/hosts /etc/hosts ro - ext4 /dev/sda1 rw',
      dockerFile(42, SELF, 'resolv.conf'),
      wrongData('/other', '8:17', '/dev/sdb1'),
    ].join('\n')
    expect((await checkDataPath(deps(mi, answers, async () => both))).status).not.toBe('ok')
  })

  it('all three /etc files bound from the other container (live P1c): not ok', async () => {
    const mi = [rootNoUpper, dockerFile(40, OTHER, 'hostname'), dockerFile(41, OTHER, 'hosts'), dockerFile(42, OTHER, 'resolv.conf'), wrongData('/mnt/b/other')].join('\n')
    expect((await checkDataPath(deps(mi, answers, async () => both))).status).not.toBe('ok')
  })

  it('control: all three Docker files name this container, symlinked DATA_PATH: ok', async () => {
    const self: Record<string, InspectedContainer> = { [SELF]: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] } }
    const mi = [rootNoUpper, dockerFile(40, SELF, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf'), wrongData('/data/real/smt')].join('\n')
    expect((await checkDataPath(deps(mi, self, async () => both))).status).toBe('ok')
  })

  it('control: the wrong panel with Docker\'s own files is still a mismatch naming both paths', async () => {
    const mi = [rootNoUpper, dockerFile(40, SELF, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf'), wrongData('/mnt/b/other')].join('\n')
    const r = await checkDataPath(deps(mi, { [SELF]: { Id: SELF, Name: '/panel', Mounts: [bind('/mnt/b/other', DATA)] } }, async () => both))
    expect(r.status).toBe('mismatch')
    expect(r.message).toContain('/mnt/b/other')
  })
})

describe('R7-2: a correct panel on a host with many containers', () => {
  let server: http.Server | undefined
  let dir = ''
  afterEach(async () => {
    if (server) await new Promise<void>((r) => server!.close(() => r()))
    server = undefined
    if (dir) fs.rmSync(dir, { recursive: true, force: true })
    dir = ''
  })

  it('3000 compose containers (~7 MiB list) do not block the panel', async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r7-'))
    const sock = path.join(dir, 'docker.sock')
    const labels: Record<string, string> = {}
    for (const k of ['config-hash', 'project.config_files', 'project.working_dir', 'depends_on', 'image', 'version']) {
      labels[`com.docker.compose.${k}`] = 'x'.repeat(380)
    }
    const list: unknown[] = [{ Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]
    for (let i = 0; i < 3000; i++) {
      list.push({ Id: i.toString(16).padStart(64, 'c'), Names: [`/p${i}-db`], Labels: labels, HostConfig: { NetworkMode: `p${i}_default` } })
    }
    const body = JSON.stringify(list)
    expect(body.length).toBeGreaterThan(6 * 1024 * 1024)
    server = http.createServer((_req, res) => res.end(body))
    await new Promise<void>((r) => server!.listen(sock, r))
    const mi = [rootNoUpper, dockerFile(40, SELF, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf'), `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`].join('\n')
    const r = await checkDataPath(deps(mi, { [SELF]: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] } }, dockerList({ socketPath: sock })))
    expect(r.message).toBeUndefined()
    expect(r.status).toBe('ok')
  })
})
