/**
 * The own id may be the 12-hex short id (hostname fallback). The shared-network-namespace check needs
 * the full id, because Docker lists a sharer's NetworkMode as `container:<full 64-hex id>`. The full
 * id is taken from the daemon's answer and must be trustworthy, or the guard says "unverified".
 */
import { afterEach, describe, expect, it } from 'vitest'

import { checkDataPath, resetDataPathGuardCache, type GuardDeps, type InspectedContainer } from '../src/lib/data-path-guard'

const FULL = '7c88bc6bae6a' + 'd'.repeat(52)
const DATA = '/srv/smt'
const rootNoUpper = '30 20 0:50 / / rw,relatime - overlay overlay rw'
const ownEtc = ['hostname', 'hosts', 'resolv.conf']
  .map((f, i) => `${40 + i} 30 8:1 /opt/panel-etc/${f} /etc/${f} ro - ext4 /dev/sda1 rw`)
  .join('\n')
const mountinfo = [rootNoUpper, ownEtc, `51 30 8:1 ${DATA} ${DATA} rw - ext4 /dev/sda1 rw`].join('\n')
const bind = { Type: 'bind', Source: DATA, Destination: DATA, RW: true }

function deps(answer: InspectedContainer, listCalls: number[] = []): GuardDeps {
  return {
    env: { SUPABASE_MULTITENANT_MODE: 'production', DATA_PATH: DATA },
    exists: (p: string) => p === '/.dockerenv',
    readFile: (p: string) => {
      if (p === '/proc/self/mountinfo') return mountinfo + '\n'
      throw new Error('ENOENT')
    },
    hostname: () => FULL.slice(0, 12),
    inspect: async () => answer,
    listContainers: async () => {
      listCalls.push(1)
      return [{ Id: FULL, Names: ['/panel'], HostConfig: { NetworkMode: 'bridge' } }]
    },
  } as unknown as GuardDeps
}

afterEach(() => resetDataPathGuardCache())

describe('short id is resolved to the full id from the daemon answer', () => {
  it('a full id that the short id prefixes: ok when nobody shares the namespace', async () => {
    const r = await checkDataPath(deps({ Id: FULL, Name: '/panel', Mounts: [bind] }))
    expect(r.status).toBe('ok')
  })

  it('an upper-case full id is accepted', async () => {
    const r = await checkDataPath(deps({ Id: FULL.toUpperCase(), Name: '/panel', Mounts: [bind] }))
    expect(r.status).toBe('ok')
  })

  it.each([
    ['missing', undefined],
    ['another container (not prefixed by the short id)', 'a'.repeat(64)],
    ['too short', FULL.slice(0, 40)],
    ['not hex', 'z'.repeat(64)],
    ['a path', '../../images/json' + 'a'.repeat(50)],
    ['a number', 12345 as unknown as string],
  ])('an answer whose Id is %s is unverified, never ok', async (_label, Id) => {
    const r = await checkDataPath(deps({ Id, Name: '/panel', Mounts: [bind] }))
    expect(r.status).toBe('unverified')
    expect(r.message).toContain('full id')
  })
})
