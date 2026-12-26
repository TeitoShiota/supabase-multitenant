import { spawnSync } from 'node:child_process'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'

/**
 * Reviewer attack cases, round 2: the "tenant container reaches the daemon or the host" classifier.
 *
 * `mounts_docker_sock` is a list of known-bad names (socket names, socket dirs, host views, caps).
 * Each variant below gives a container the daemon or the host and is classified as contained. The
 * first one was measured live: a named volume of the local driver with `o=bind,device=/var/run`
 * puts the runtime socket at /x/docker.sock inside the container, and inspect shows only
 * `Type: volume`, `Source: /var/lib/docker/volumes/<name>/_data`.
 *
 * The fix asked for is the class, not these names: decide from an allowlist of what a tenant
 * container may have (bind sources under its own project dir, its own `<slug>_*` volumes without
 * bind options, no devices or device rules, default security options and runtime), not a longer
 * denylist.
 */
const script = path.resolve('tests/isolation/dataplane/dataplane.py')

function classify(info: unknown): unknown {
  const code = [
    'import importlib.util, json, sys',
    `spec = importlib.util.spec_from_file_location('dp', ${JSON.stringify(script)})`,
    'dp = importlib.util.module_from_spec(spec); spec.loader.exec_module(dp)',
    'print(json.dumps(dp.mounts_docker_sock(json.loads(sys.stdin.read()))))',
  ].join('\n')
  const r = spawnSync('python3', ['-I', '-c', code], { input: JSON.stringify(info), encoding: 'utf8' })
  if (r.status !== 0) throw new Error(r.stderr)
  return JSON.parse(r.stdout)
}

const projectDir = '/srv/smt/projects/acme/docker'
const ordinary = {
  Name: '/acme-db',
  Mounts: [
    { Type: 'bind', Source: `${projectDir}/volumes/db/data`, Destination: '/var/lib/postgresql/data' },
    { Type: 'volume', Name: 'acme_db-config', Source: '/var/lib/docker/volumes/acme_db-config/_data', Destination: '/etc/postgresql-custom', Driver: 'local' },
  ],
  HostConfig: { NetworkMode: 'acme_default', Binds: [`${projectDir}/volumes/db/data:/var/lib/postgresql/data`] },
  Config: { Env: ['POSTGRES_HOST=/var/run/postgresql'] },
}

const escapes: Record<string, unknown> = {
  'named volume bound to /var/run (local driver, o=bind) [live]': {
    Mounts: [{ Type: 'volume', Name: 'sock', Source: '/var/lib/docker/volumes/sock/_data', Destination: '/x', Driver: 'local' }],
  },
  '/dev bind (host block devices)': { Mounts: [{ Type: 'bind', Source: '/dev', Destination: '/hostdev' }] },
  'device cgroup rule b *:* rwm': { HostConfig: { DeviceCgroupRules: ['b *:* rwm'] } },
  '/etc bind (host cron, passwd)': { Mounts: [{ Type: 'bind', Source: '/etc', Destination: '/hostetc' }] },
  '/root bind': { Mounts: [{ Type: 'bind', Source: '/root', Destination: '/r' }] },
  '/var/lib/docker/containers bind (every container log and config)': {
    Mounts: [{ Type: 'bind', Source: '/var/lib/docker/containers', Destination: '/c' }],
  },
  'Binds written /var/./run': { HostConfig: { Binds: ['/var/./run:/r'] } },
  'SELinux label=disable': { HostConfig: { SecurityOpt: ['label=disable'] } },
  'custom runtime': { HostConfig: { Runtime: 'sysbox-runc' } },
}

describe('reviewer R7: data-plane classifier decides by allowlist, not by known names', () => {
  it('an ordinary tenant container is contained (negative control)', () => {
    expect(classify(ordinary)).toEqual([])
  })
  for (const [name, info] of Object.entries(escapes)) {
    it(`flags: ${name}`, () => {
      expect(classify(info)).not.toEqual([])
    })
  }
})
