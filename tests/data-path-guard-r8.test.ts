/**
 * Reviewer acceptance, round 8.
 *
 * R8-1 (class: trusting spoofable identity evidence, continued). 5fcf98e's nonce proves only that the
 * inspected container sees the DATA_PATH ROOT directory as the same directory. It does not prove that
 * the inspected container is this one. Every later decision still reads the inspected container's
 * answer: the nested-mount check (`Mounts`), the tmpfs check (`HostConfig.Tmpfs`), and
 * `ridesAlong()`, which excuses any mount in OUR mountinfo whose parent chain reaches a bind that
 * container lists. A wrong panel binds another container's Docker files over /etc (or sets
 * `--hostname <other short id>`), has a CORRECT same-path bind on DATA_PATH, and puts a wrong mount
 * BELOW DATA_PATH: a bind from another dir, a tmpfs, or a named/anonymous volume. Its own nested
 * mount is excused as a "host submount", the nonce at the root passes, and the nested checks run on
 * the victim's Mounts: status ok. The same panel inspected truthfully gives a mismatch (C2/C3).
 * Reproduced live on Docker 29.10.2 (rev-a/r8/live-r8.log F1-F5, live-r8b.log F7-F8: all ok).
 *
 * Required: a decision may rest on the inspected container's answer only once it is proven to be
 * this container, or every own mount at/below DATA_PATH must be proven independently. Options:
 * (a) a nonce in a directory that is covered only by this container's root/writable layer (no mount
 * in our mountinfo covers it), checked with HEAD /containers/<id>/archive (live probe in
 * live-r8b.log: 200 for the own id, 404 for another container); or (b) one nonce per own mount
 * point near DATA_PATH (DATA_PATH and every submount below it), each of which must be visible in the
 * inspected container at the same path. Never let ridesAlong() excuse a mount without such a proof.
 * A correct panel with a real host submount (R3-S) must stay ok, and a correct panel must never be a
 * mismatch.
 *
 * The daemon is modelled below (`view`/`daemonSees`): which host directory each container sees at
 * a path. Your visibleToDaemon (or whatever proof dep you add) must be wired to `daemonSees`; you may
 * change the dep's name/signature in `deps()`, but keep the views and the assertions.
 */
import { afterEach, describe, expect, it } from 'vitest'
import * as path from 'path'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const OTHER = '07e2' + 'b'.repeat(60)
const DATA = '/srv/smt'
const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const dockerFile = (n: number, id: string, f: string) => `${n} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`
const ownEtc = (n: number, f: string) => `${n} 30 8:1 /opt/panel/${f} /etc/${f} ro - ext4 /dev/sda1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })
const dataBind = (root = DATA) => `51 30 8:1 ${root} ${DATA} rw - ext4 /dev/sda1 rw`

type View = [point: string, hostDir: string][]
const isUnder = (p: string, d: string) => p === d || p.startsWith(d.endsWith('/') ? d : d + '/')
/** The host directory (or private layer/tmpfs) a container sees at path p. */
function resolve(views: Record<string, View>, id: string, p: string): string {
  const v = views[id] ?? []
  const hit = v.filter(([pt]) => isUnder(p, pt)).sort((a, b) => b[0].length - a[0].length)[0]
  if (!hit) return `layer:${id}:${p}`
  return path.posix.join(hit[1], path.posix.relative(hit[0], p))
}

function deps(mountinfo: string[], answers: Record<string, InspectedContainer>, views: Record<string, View>, hostname = 'panel'): GuardDeps {
  const list = Object.values(answers).map((a) => ({ Id: a.Id, Names: [a.Name], HostConfig: { NetworkMode: 'bridge' } }))
  // a file this process (the real SELF) writes at p is seen by container `id` at p iff both resolve
  // p to the same directory
  const daemonSees = async (id: string, p: string) => id in views && resolve(views, id, p) === resolve(views, SELF, p)
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo.join('\n') + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => hostname,
    inspect: async (id: string) => {
      const a = answers[id] ?? Object.values(answers).find((x) => x.Id?.startsWith(id))
      if (!a) throw new Error(`no such container: ${id}`)
      return a
    },
    listContainers: async () => list,
    visibleToDaemon: daemonSees,
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

// OTHER: a container that mounts DATA_PATH same-path and nothing else (the victim).
const victim: InspectedContainer = { Id: OTHER, Name: '/victim', Mounts: [bind(DATA, DATA)] }
const victimView: View = [[DATA, `host:${DATA}`]]
const forged3 = [dockerFile(40, OTHER, 'hostname'), dockerFile(41, OTHER, 'hosts'), dockerFile(42, OTHER, 'resolv.conf')]
const forgedHostnameOnly = [dockerFile(40, OTHER, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf')]
const own3 = [dockerFile(40, SELF, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf')]
const noDockerFiles = [ownEtc(40, 'hostname'), ownEtc(41, 'hosts'), ownEtc(42, 'resolv.conf')]

// Wrong mounts below DATA_PATH (parent 51 = the DATA_PATH bind), each with SELF's true answer/view.
const wrongBelow = {
  'bind from another dir on DATA/projects': {
    line: `52 51 8:1 /srv/other ${DATA}/projects rw - ext4 /dev/sda1 rw`,
    self: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind('/srv/other', `${DATA}/projects`)] } as InspectedContainer,
    view: [[DATA, `host:${DATA}`], [`${DATA}/projects`, 'host:/srv/other']] as View,
  },
  'tmpfs on DATA/projects': {
    line: `52 51 0:77 / ${DATA}/projects rw - tmpfs tmpfs rw`,
    self: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)], HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } } } as InspectedContainer,
    view: [[DATA, `host:${DATA}`], [`${DATA}/projects`, `tmpfs:${SELF}`]] as View,
  },
  'named volume on DATA/core': {
    line: `52 51 8:1 /var/lib/docker/volumes/smtvol/_data ${DATA}/core rw - ext4 /dev/sda1 rw`,
    self: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), { Type: 'volume', Name: 'smtvol', Source: '/var/lib/docker/volumes/smtvol/_data', Destination: `${DATA}/core`, RW: true }] } as InspectedContainer,
    view: [[DATA, `host:${DATA}`], [`${DATA}/core`, 'host:/var/lib/docker/volumes/smtvol/_data']] as View,
  },
  'anonymous volume two levels down (DATA/projects/deep)': {
    line: `52 51 8:1 /var/lib/docker/volumes/0123abcd/_data ${DATA}/projects/deep rw - ext4 /dev/sda1 rw`,
    self: { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), { Type: 'volume', Name: '0123abcd', Source: '/var/lib/docker/volumes/0123abcd/_data', Destination: `${DATA}/projects/deep`, RW: true }] } as InspectedContainer,
    view: [[DATA, `host:${DATA}`], [`${DATA}/projects/deep`, 'host:/var/lib/docker/volumes/0123abcd/_data']] as View,
  },
}

describe('R8-1: a forged identity plus a correct DATA_PATH root must not hide a wrong mount below it', () => {
  for (const [name, w] of Object.entries(wrongBelow)) {
    it(`control (truthful identity), ${name}: mismatch`, async () => {
      const r = await checkDataPath(deps([rootNoUpper, ...own3, dataBind(), w.line], { [SELF]: w.self, [OTHER]: victim }, { [SELF]: w.view, [OTHER]: victimView }))
      expect(r.status).toBe('mismatch')
    })
    it(`all three /etc files forged, ${name}: not ok`, async () => {
      const r = await checkDataPath(deps([rootNoUpper, ...forged3, dataBind(), w.line], { [SELF]: w.self, [OTHER]: victim }, { [SELF]: w.view, [OTHER]: victimView }))
      expect(r.status).not.toBe('ok')
    })
  }

  it('only /etc/hostname forged, bind from another dir below DATA_PATH: not ok', async () => {
    const w = wrongBelow['bind from another dir on DATA/projects']
    const r = await checkDataPath(deps([rootNoUpper, ...forgedHostnameOnly, dataBind(), w.line], { [SELF]: w.self, [OTHER]: victim }, { [SELF]: w.view, [OTHER]: victimView }))
    expect(r.status).not.toBe('ok')
  })

  it('no Docker files, UTS hostname set to the other short id, bind from another dir below DATA_PATH: not ok', async () => {
    const w = wrongBelow['bind from another dir on DATA/projects']
    const r = await checkDataPath(
      deps([rootNoUpper, ...noDockerFiles, dataBind(), w.line], { [SELF]: w.self, [OTHER]: victim }, { [SELF]: w.view, [OTHER]: victimView }, OTHER.slice(0, 12))
    )
    expect(r.status).not.toBe('ok')
  })

  it('no Docker files, UTS hostname set to the other short id, tmpfs below DATA_PATH: not ok', async () => {
    const w = wrongBelow['tmpfs on DATA/projects']
    const r = await checkDataPath(
      deps([rootNoUpper, ...noDockerFiles, dataBind(), w.line], { [SELF]: w.self, [OTHER]: victim }, { [SELF]: w.view, [OTHER]: victimView }, OTHER.slice(0, 12))
    )
    expect(r.status).not.toBe('ok')
  })
})

describe('R8 controls: correct panels stay ok', () => {
  it('own Docker files, symlinked DATA_PATH, a real host submount below it (backup disk): ok', async () => {
    const self: InspectedContainer = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] }
    const mi = [rootNoUpper, ...own3, dataBind('/data/real/smt'), `52 51 8:33 / ${DATA}/backups rw - ext4 /dev/sdc1 rw`]
    // the host disk at /data/real/smt/backups rides along in the recursive bind
    const r = await checkDataPath(deps(mi, { [SELF]: self, [OTHER]: victim }, { [SELF]: [[DATA, 'host:/data/real/smt']], [OTHER]: victimView }))
    expect(r.message).toBeUndefined()
    expect(r.status).toBe('ok')
  })

  it('own Docker files, a correct same-path nested bind below DATA_PATH: ok', async () => {
    const self: InspectedContainer = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(`${DATA}/projects`, `${DATA}/projects`)] }
    const mi = [rootNoUpper, ...own3, dataBind(), `52 51 8:1 ${DATA}/projects ${DATA}/projects rw - ext4 /dev/sda1 rw`]
    const r = await checkDataPath(deps(mi, { [SELF]: self, [OTHER]: victim }, { [SELF]: [[DATA, `host:${DATA}`]], [OTHER]: victimView }))
    expect(r.message).toBeUndefined()
    expect(r.status).toBe('ok')
  })
})
