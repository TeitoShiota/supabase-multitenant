/**
 * Identity proof from the writable layer, and per-mount proof below DATA_PATH.
 *
 * Class: trusting spoofable identity evidence. The inspected container's answer (Mounts, Tmpfs) may
 * only decide once it is proven to be about THIS container. Proofs: (a) a nonce in a directory that
 * only our own writable layer covers; (b) without it, a nonce at DATA_PATH plus one per own mount
 * below it.
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const SELF = '5e1f' + 'a'.repeat(60)
const DATA = '/srv/smt'
const root = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const ownEtc = ['hostname', 'hosts', 'resolv.conf'].map((f, i) => `${40 + i} 30 8:1 /opt/etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
const data = `51 30 8:1 /data/real/smt ${DATA} rw - ext4 /dev/sda1 rw`
const sub = (n: number, point: string) => `${n} 51 8:1 /elsewhere${point} ${point} rw - ext4 /dev/sda1 rw`
const bind = (s: string, d: string) => ({ Type: 'bind', Source: s, Destination: d, RW: true })
const alone = [{ Id: SELF, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]

function deps(lines: string[], answer: InspectedContainer, visible: (id: string, p: string) => boolean): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return lines.join('\n') + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => SELF.slice(0, 12),
    inspect: async () => answer,
    listContainers: async () => alone,
    visibleToDaemon: async (id: string, p: string) => visible(id, p),
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('layer nonce', () => {
  const plain = { Id: SELF, Name: '/panel', Mounts: [bind(DATA, DATA)] } as InspectedContainer

  it('proves identity: a symlinked DATA_PATH with the hostname fallback id is ok', async () => {
    const r = await checkDataPath(deps([root, ...ownEtc, data], plain, (_id, p) => p === '/tmp'))
    expect(r.status).toBe('ok')
  })

  it('the proof asks for the full id and is skipped when every layer dir is covered by an own mount', async () => {
    const asked: string[] = []
    const covered = ['/tmp', '/var/tmp', '/app', '/root', '/home', '/opt'].map((p, i) => `6${i} 30 8:2 / ${p} rw - ext4 /dev/sdb rw`)
    const r = await checkDataPath(deps([root, ...ownEtc, data, ...covered], plain, (id, p) => (asked.push(`${id}:${p}`), p === '/tmp')))
    expect(asked.filter((a) => /:(\/tmp|\/var\/tmp|\/app|\/root|\/home|\/opt)$/.test(a))).toEqual([])
    expect(r.status).toBe('unverified')
  })

  it('a daemon that sees neither the layer file nor the DATA_PATH file (404): source check refuses', async () => {
    const r = await checkDataPath(deps([root, ...ownEtc, data], plain, () => false))
    expect(r.status).toBe('unverified')
  })

  it('no layer proof but the DATA_PATH root proven and nothing below it: ok', async () => {
    const r = await checkDataPath(deps([root, ...ownEtc, data], plain, (_id, p) => p === DATA))
    expect(r.status).toBe('ok')
  })
})

describe('no layer proof: every own mount below DATA_PATH must be seen by the inspected container', () => {
  const victim = { Id: SELF, Name: '/victim', Mounts: [bind(DATA, DATA)] } as InspectedContainer
  const rootOnly = (_id: string, p: string) => p === DATA

  it('a mount below DATA_PATH the daemon does not see: unverified (forged identity, wrong nested bind)', async () => {
    const r = await checkDataPath(deps([root, ...ownEtc, `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`, sub(52, `${DATA}/projects`)], victim, rootOnly))
    expect(r.status).toBe('unverified')
  })

  it('a mount below DATA_PATH the daemon sees: ok', async () => {
    const answer = { ...victim, Mounts: [bind(DATA, DATA)] } as InspectedContainer
    const r = await checkDataPath(deps([root, ...ownEtc, `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`, sub(52, `${DATA}/projects`)], answer, (_id, p) => p === DATA || p === `${DATA}/projects`))
    expect(r.status).toBe('ok')
  })

  it('a tmpfs the answer lists near DATA_PATH that this process does not have: unverified', async () => {
    const answer = { ...victim, HostConfig: { Tmpfs: { [`${DATA}/projects`]: '' } } } as InspectedContainer
    const r = await checkDataPath(deps([root, ...ownEtc, `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`], answer, rootOnly))
    expect(r.status).not.toBe('ok')
  })

  it('more than 32 mounts below DATA_PATH: unverified, no 33 daemon round trips', async () => {
    const subs = Array.from({ length: 40 }, (_, i) => sub(100 + i, `${DATA}/p${i}`))
    let calls = 0
    const r = await checkDataPath(deps([root, ...ownEtc, `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`, ...subs], victim, (_id, p) => (calls++, p === DATA)))
    expect(r.status).toBe('unverified')
    expect(calls).toBeLessThan(10)
  })
})
