import { describe, expect, it } from 'vitest'
import { bindSourcesFromConfig } from '@/lib/compose-binds'

/**
 * Class: which resolved-config entries the daemon bind-mounts from the host. Every host-path-carrying
 * field of `docker compose config --format json`, one cell each (the inventory is in compose-binds.ts).
 */
const volumeConfig = (driver_opts: Record<string, unknown>) => ({ volumes: { v: { driver_opts } } })

describe('bindSourcesFromConfig: top-level volume driver_opts.o', () => {
  const binds = ['bind', 'rbind', 'ro,bind', 'bind,ro', 'ro,bind,nosuid', 'rbind,ro', 'ro,rbind', 'ro,rbind,nosuid', ' bind', 'ro, rbind', 'bind ,ro']
  for (const o of binds) it(`o=${JSON.stringify(o)} binds the device`, () => {
    expect(bindSourcesFromConfig(volumeConfig({ type: 'none', o, device: '/srv/d' }))).toEqual(['/srv/d'])
  })
  const notBinds = ['', 'ro', 'nfs', 'addr=10.0.0.1,rw', 'bindx', 'xbind', 'nobind', 'rbinds', 'size=1g,uid=1']
  for (const o of notBinds) it(`o=${JSON.stringify(o)} is not a host bind`, () => {
    expect(bindSourcesFromConfig(volumeConfig({ type: 'none', o, device: '/srv/d' }))).toEqual([])
  })
  it('no o, no device, non-string values: nothing, no throw', () => {
    expect(bindSourcesFromConfig(volumeConfig({ device: '/srv/d' }))).toEqual([])
    expect(bindSourcesFromConfig(volumeConfig({ o: 'rbind' }))).toEqual([])
    expect(bindSourcesFromConfig(volumeConfig({ o: ['rbind'], device: '/srv/d' }))).toEqual([])
    expect(bindSourcesFromConfig(volumeConfig({ o: 'rbind', device: 5 }))).toEqual([])
  })
  it('a relative device is still reported (the guard refuses it)', () => {
    expect(bindSourcesFromConfig(volumeConfig({ o: 'rbind', device: 'rel/dir' }))).toEqual(['rel/dir'])
  })
})

describe('bindSourcesFromConfig: the other host-path fields', () => {
  it('service bind, configs.file and secrets.file are reported; volume, tmpfs are not', () => {
    const config = {
      services: { s: { volumes: [{ type: 'bind', source: '/a' }, { type: 'volume', source: 'v' }, { type: 'tmpfs', target: '/t' }] } },
      configs: { c: { file: '/b' }, d: { content: 'x' } },
      secrets: { k: { file: '/c' }, e: { environment: 'X' } },
    }
    expect(bindSourcesFromConfig(config).sort()).toEqual(['/a', '/b', '/c'])
  })
})
