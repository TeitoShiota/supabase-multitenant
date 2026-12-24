/**
 * Reviewer acceptance, round 9.
 *
 * R9-1 (class: trusting spoofable identity evidence, continued). 5f929ba's layer nonce skips a
 * LAYER_DIR only when one of OUR mount points covers it as a string (`isUnder(dir, m.point)`). It
 * never resolves the directory. When /tmp (or /var/tmp, /opt, ..., or an ancestor such as /var) is a
 * SYMLINK into a bind mount, the "layer" nonce lands in that bind's host directory. A forged-identity
 * victim with the same bind and the same symlink then has the file too, HEAD /containers/<victim>/
 * archive answers 200 (Docker resolves the symlink inside the container), identity counts as
 * proven, and the victim's answer decides: a wrong bind or tmpfs below DATA_PATH gives status ok.
 * Reproduced live on Docker 29.10.2 (rev-a/r9/live-r9.log): L1 (/tmp -> DATA/tmp, wrong bind
 * below DATA), L2 (same, tmpfs below DATA) and L3 (/var/tmp -> a shared bind outside DATA) are all
 * ok; L0 (own identity, same symlink) is a mismatch and L4 (forged, no symlink) unverified.
 *
 * Required (fix the class, not /tmp): a layer proof counts only when the file the panel writes
 * really lands in its own writable layer, i.e. the RESOLVED directory (realpath, every path
 * component) is not at or below any own mount point. A dir that cannot be resolved (missing,
 * EACCES) gives no proof and no crash. These tests model the resolution with a `realpath` dep on
 * GuardDeps (default `fs.realpathSync`). If you resolve elsewhere, keep an injectable seam with the
 * same meaning so these tests run unchanged except for its name.
 *
 * The daemon is modelled as in r8: a file SELF writes at p is seen by container `id` at p iff both
 * resolve p to the same host directory (`views`; a symlink is modelled as a view entry, because
 * that is what it does to the path).
 */
import { afterEach, describe, expect, it } from 'vitest'
import * as path from 'path'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const OTHER = '07e2' + 'b'.repeat(60)
const DATA = '/srv/smt'
const SHARED = '/srv/shared'
const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const dockerFile = (n: number, id: string, f: string) => `${n} 30 8:1 /var/lib/docker/containers/${id}/${f} /etc/${f} rw - ext4 /dev/sda1 rw`
const bind = (source: string, destination: string) => ({ Type: 'bind', Source: source, Destination: destination, RW: true })
const dataLine = `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`
const sharedLine = `53 30 8:1 ${SHARED} ${SHARED} rw - ext4 /dev/sda1 rw`
const wrongBindLine = `52 51 8:1 /srv/other ${DATA}/projects rw - ext4 /dev/sda1 rw`
const tmpfsLine = `52 51 0:77 / ${DATA}/projects rw - tmpfs tmpfs rw`
const forged3 = [dockerFile(40, OTHER, 'hostname'), dockerFile(41, OTHER, 'hosts'), dockerFile(42, OTHER, 'resolv.conf')]
const own3 = [dockerFile(40, SELF, 'hostname'), dockerFile(41, SELF, 'hosts'), dockerFile(42, SELF, 'resolv.conf')]

type View = [point: string, hostDir: string][]
const isUnder = (p: string, d: string) => p === d || p.startsWith(d.endsWith('/') ? d : d + '/')
function resolve(views: Record<string, View>, id: string, p: string): string {
  const v = views[id] ?? []
  const hit = v.filter(([pt]) => isUnder(p, pt)).sort((a, b) => b[0].length - a[0].length)[0]
  if (!hit) return `layer:${id}:${p}`
  return path.posix.join(hit[1], path.posix.relative(hit[0], p))
}

function deps(
  mountinfo: string[],
  answers: Record<string, InspectedContainer>,
  views: Record<string, View>,
  links: Record<string, string>,
  missing: string[] = []
): GuardDeps {
  const list = Object.values(answers).map((a) => ({ Id: a.Id, Names: [a.Name], HostConfig: { NetworkMode: 'bridge' } }))
  const daemonSees = async (id: string, p: string) => id in views && resolve(views, id, p) === resolve(views, SELF, p)
  // SELF's own symlinks: the longest link prefix of p is replaced by its target
  const realpath = (p: string) => {
    if (missing.some((m) => isUnder(p, m))) throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' })
    const hit = Object.keys(links).filter((l) => isUnder(p, l)).sort((a, b) => b.length - a.length)[0]
    return hit ? path.posix.join(links[hit], path.posix.relative(hit, p)) : p
  }
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo.join('\n') + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => 'panel',
    inspect: async (id: string) => {
      const a = answers[id] ?? Object.values(answers).find((x) => x.Id?.startsWith(id))
      if (!a) throw new Error(`no such container: ${id}`)
      return a
    },
    listContainers: async () => list,
    visibleToDaemon: daemonSees,
    realpath,
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

// The victim mounts DATA (and SHARED) same-path and carries the same symlinks.
const victim: InspectedContainer = { Id: OTHER, Name: '/victim', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED)] }

describe('R9-1: a layer dir that is a symlink into a mount is not a layer proof', () => {
  const cases: [string, string, InspectedContainer, View, Record<string, string>][] = [
    [
      'live L1: /tmp -> DATA/tmp, wrong bind below DATA',
      wrongBindLine,
      { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED), bind('/srv/other', `${DATA}/projects`)] },
      [[DATA, `host:${DATA}`], [SHARED, `host:${SHARED}`], ['/tmp', `host:${DATA}/tmp`], [`${DATA}/projects`, 'host:/srv/other']],
      { '/tmp': `${DATA}/tmp` },
    ],
    [
      'live L2: /tmp -> DATA/tmp, tmpfs below DATA',
      tmpfsLine,
      { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED)], HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } } },
      [[DATA, `host:${DATA}`], [SHARED, `host:${SHARED}`], ['/tmp', `host:${DATA}/tmp`], [`${DATA}/projects`, `tmpfs:${SELF}`]],
      { '/tmp': `${DATA}/tmp` },
    ],
    [
      'live L3: /var/tmp -> a shared bind outside DATA, wrong bind below DATA',
      wrongBindLine,
      { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED), bind('/srv/other', `${DATA}/projects`)] },
      [[DATA, `host:${DATA}`], [SHARED, `host:${SHARED}`], ['/var/tmp', `host:${SHARED}`], [`${DATA}/projects`, 'host:/srv/other']],
      { '/var/tmp': SHARED },
    ],
    [
      'an ANCESTOR symlink: /var -> SHARED/var, so /var/tmp resolves into the shared bind',
      wrongBindLine,
      { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED), bind('/srv/other', `${DATA}/projects`)] },
      [[DATA, `host:${DATA}`], [SHARED, `host:${SHARED}`], ['/var', `host:${SHARED}/var`], [`${DATA}/projects`, 'host:/srv/other']],
      { '/var': `${SHARED}/var` },
    ],
    [
      '/opt -> DATA/opt (any LAYER_DIR, not only /tmp), tmpfs below DATA',
      tmpfsLine,
      { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA), bind(SHARED, SHARED)], HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } } },
      [[DATA, `host:${DATA}`], [SHARED, `host:${SHARED}`], ['/opt', `host:${DATA}/opt`], [`${DATA}/projects`, `tmpfs:${SELF}`]],
      { '/opt': `${DATA}/opt` },
    ],
  ]
  for (const [name, line, self, selfView, links] of cases) {
    const victimView: View = selfView.filter(([p]) => !isUnder(p, `${DATA}/projects`))
    it(`control (truthful id): ${name} -> mismatch`, async () => {
      const r = await checkDataPath(deps([rootNoUpper, ...own3, dataLine, sharedLine, line], { [SELF]: self, [OTHER]: victim }, { [SELF]: selfView, [OTHER]: victimView }, links))
      expect(r.status).toBe('mismatch')
    })
    it(`forged identity: ${name} -> not ok`, async () => {
      const r = await checkDataPath(deps([rootNoUpper, ...forged3, dataLine, sharedLine, line], { [SELF]: self, [OTHER]: victim }, { [SELF]: selfView, [OTHER]: victimView }, links))
      expect(r.status).not.toBe('ok')
    })
  }
})

describe('R9 controls: correct panels stay ok', () => {
  it('own identity, /tmp symlinked into DATA, nothing wrong: ok (another layer dir or the per-mount proof carries it)', async () => {
    const self: InspectedContainer = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] }
    const r = await checkDataPath(
      deps([rootNoUpper, ...own3, dataLine], { [SELF]: self, [OTHER]: victim }, { [SELF]: [[DATA, `host:${DATA}`], ['/tmp', `host:${DATA}/tmp`]], [OTHER]: [[DATA, `host:${DATA}`]] }, { '/tmp': `${DATA}/tmp` })
    )
    expect(r.message).toBeUndefined()
    expect(r.status).toBe('ok')
  })

  it('layer dirs that do not exist (realpath throws) are skipped without a crash: ok', async () => {
    const self: InspectedContainer = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] }
    const r = await checkDataPath(
      deps([rootNoUpper, ...own3, dataLine], { [SELF]: self, [OTHER]: victim }, { [SELF]: [[DATA, `host:${DATA}`]], [OTHER]: [[DATA, `host:${DATA}`]] }, {}, ['/home', '/opt', '/root'])
    )
    expect(r.message).toBeUndefined()
    expect(r.status).toBe('ok')
  })
})
