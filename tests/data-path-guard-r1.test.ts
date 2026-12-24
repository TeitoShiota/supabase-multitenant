// REVIEWER ACCEPTANCE (round 1) — expected to FAIL on 862730e; the builder makes them pass.
import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'

import { findSelfContainerId } from '../src/lib/data-path-guard'

const ID = 'c'.repeat(64)

describe('R1: own container id when Docker data-root is its own filesystem / not under */docker/*', () => {
  it('reads the id from /containers/<id>/hostname (data-root on a separate disk, mountinfo root is fs-relative)', () => {
    const mi = `4 2 8:17 /containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sdb1 rw\n`
    expect(findSelfContainerId(mi, 'my-panel')).toBe(ID)
  })
  it('reads the id with a custom data-root such as /mnt/dockerdata', () => {
    const mi = `4 2 8:1 /mnt/dockerdata/containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n`
    expect(findSelfContainerId(mi, 'my-panel')).toBe(ID)
  })
  it('takes the id from the /etc/hostname mount, not from an earlier bind of ANOTHER container dir (log shipper)', () => {
    const other = 'd'.repeat(64)
    const mi =
      `3 2 8:1 /var/lib/docker/containers/${other}/ /logs/other rw - ext4 /dev/sda1 rw\n` +
      `4 2 8:1 /var/lib/docker/containers/${ID}/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n`
    expect(findSelfContainerId(mi, 'my-panel')).toBe(ID)
  })
})

describe('R3: repo launchers use the same-path layout the guard demands', () => {
  it('scripts/smt (README quick start, make up) does not map the data dir to a different /data', () => {
    const s = readFileSync('scripts/smt', 'utf8')
    expect(s).not.toMatch(/DATA_PATH="\/data"/)
    expect(s).not.toMatch(/:\/data"/)
  })
  it('deploy/coolify template does not keep DATA_PATH in a named volume at /data', () => {
    const s = readFileSync('deploy/coolify/supabase-multitenant.yml', 'utf8')
    expect(s).not.toMatch(/^\s*-\s*panel_data:\/data\s*$/m)
  })
})

const mocks = vi.hoisted(() => ({ exec: vi.fn(), del: vi.fn(), delMany: vi.fn() }))
vi.mock('@/lib/db', () => ({
  prisma: {
    project: { findUnique: async () => ({ id: 'p1', slug: 'victim' }), delete: mocks.del },
    projectEnvVar: { deleteMany: mocks.delMany },
  },
}))
vi.mock('@/lib/compose-env', async (o) => ({
  ...(await o<typeof import('@/lib/compose-env')>()),
  composeEnv: async () => {
    const { DataPathError } = await import('@/lib/data-path-guard')
    throw new DataPathError('DATA_PATH /data is not visible to the host Docker daemon')
  },
}))
vi.mock('@/lib/tenant-provisioning', async (o) => ({
  ...(await o<typeof import('@/lib/tenant-provisioning')>()),
  projectEnvMap: async () => ({}),
  removeTenantRouterFile: async () => undefined,
  unregisterTenantFromGateway: async () => undefined,
}))
vi.mock('@/lib/traefik', async (o) => ({ ...(await o<typeof import('@/lib/traefik')>()), removeProjectTraefikConfig: async () => undefined }))
vi.mock('child_process', async (o) => ({
  ...(await o<typeof import('child_process')>()),
  exec: (cmd: string, ...rest: unknown[]) => {
    mocks.exec(cmd)
    ;(rest[rest.length - 1] as (e: Error | null, r?: unknown) => void)(null, { stdout: '', stderr: '' })
  },
}))

describe('R2: deleteProject does not orphan a running stack when the guard refuses compose', () => {
  it('refuses the whole delete: no rm -rf of the project dir, DB row kept', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    vi.spyOn(console, 'log').mockImplementation(() => undefined)
    const { deleteProject } = await import('@/lib/project')
    const r = await deleteProject('p1')
    expect(r.success).toBe(false)
    expect(mocks.exec.mock.calls.map((c) => c[0]).filter((c: string) => /rm -rf/.test(c))).toEqual([])
    expect(mocks.del).not.toHaveBeenCalled()
  })
})
