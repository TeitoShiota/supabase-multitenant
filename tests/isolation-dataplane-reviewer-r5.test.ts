import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * Reviewer attack cases, round 5: the classifier reads the kernel's mount table for ONE row per bind
 * (the row whose mount point equals the bind's destination) and ignores every other row. Docker binds
 * and volumes are recursive, so what sits BELOW a destination comes along. All measured live (Docker
 * 29.10.2, alpine:3, the branch's real `mounts_docker_sock` fed the container's real
 * /proc/<pid>/mountinfo):
 *
 * 1. A host mount below an in-project bind source before start (`mount --bind /run
 *    <proj>/volumes/data/sub`, bind `<proj>/volumes/data:/x`): `test -S /x/sub/docker.sock` rc=0.
 *    The container's mount table has a second row `0:25 / /x/sub`. Classified contained.
 * 2. A bind with `bind-propagation=rslave`: a host mount made after start below the source shows up
 *    inside (rc=0). Inspect says `Propagation: rslave`. Classified contained before and after.
 * 3. A host mount below an own named volume's `_data`: `/v/sub/docker.sock` rc=0. Volume rows are
 *    never checked against the mount table at all, so even the volume's own row could be anything.
 *
 * The fixture below mirrors the captured mount table of a clean container (overlay root, proc/dev/sys
 * rows and masks, a declared tmpfs, the own volume, an in-project bind, /etc/hostname|hosts|resolv.conf).
 * The class fix is an allowlist over every row: each row must be explained by the root, a standard
 * runtime row, a declared tmpfs, or a declared bind/volume whose own row is inside its source; any row
 * at or below a bind/volume destination that is not that mount's own row is a finding; bind
 * propagation other than (r)private is a finding.
 */
const script = path.resolve('tests/isolation/dataplane/dataplane.py')

function classify(info: unknown, projectDir: string, volumeInfo: unknown, mountinfo: string, hostMountinfo: string): string[] {
  const code = [
    'import importlib.util, json, sys',
    `spec = importlib.util.spec_from_file_location('dp', ${JSON.stringify(script)})`,
    'dp = importlib.util.module_from_spec(spec); spec.loader.exec_module(dp)',
    'a = json.loads(sys.stdin.read())',
    "print(json.dumps(dp.mounts_docker_sock(a['info'], project_dir=a['dir'], volume_info=a['vols'], mountinfo=a['mi'], host_mountinfo=a['hmi'])))",
  ].join('\n')
  const r = spawnSync('python3', ['-I', '-c', code], {
    input: JSON.stringify({ info, dir: projectDir, vols: volumeInfo, mi: mountinfo, hmi: hostMountinfo }),
    encoding: 'utf8',
  })
  if (r.status !== 0) throw new Error(r.stderr)
  return JSON.parse(r.stdout)
}

const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r10-')))
const slug = 'acme'
const proj = path.join(base, 'projects', slug, 'docker')
const data = path.join(proj, 'volumes', 'data')
fs.mkdirSync(data, { recursive: true })
afterAll(() => fs.rmSync(base, { recursive: true, force: true }))

const id = '72dde11a61e2b4252dadd9f0d7336b6354061daa70b1c9373e935059a98bc3f6'
const volName = `${slug}_store`
const volPoint = `/var/lib/docker/volumes/${volName}/_data`
// the host: one ext4 root (8:1) holding the data dir and the docker data-root, /run on tmpfs (0:25)
const hostMi = ['22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw', '30 22 0:25 / /run rw shared:5 - tmpfs tmpfs rw', ''].join('\n')

type Opts = { propagation?: string; extra?: string[]; volRow?: string }
function container(o: Opts = {}) {
  const info = {
    Id: id,
    Name: `/${slug}-storage`,
    Config: { Labels: { 'com.docker.compose.project': slug, 'com.docker.compose.service': 'storage' } },
    Mounts: [
      { Type: 'volume', Name: volName, Source: volPoint, Destination: '/v', Driver: 'local', Propagation: '' },
      { Type: 'bind', Source: data, Destination: '/x', Propagation: o.propagation ?? 'rprivate' },
    ],
    HostConfig: { NetworkMode: `${slug}_default`, Binds: [`${volName}:/v`, `${data}:/x`], Tmpfs: { '/scratch': '' } },
    NetworkSettings: { Networks: { [`${slug}_default`]: {} } },
  }
  const rows = [
    '1823 1688 0:253 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w',
    '1825 1823 0:270 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw',
    '1826 1823 0:271 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755',
    '1827 1826 0:273 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666',
    '1828 1823 0:281 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro',
    `1829 1828 0:27 /system.slice/docker-${id}.scope /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw`,
    '1830 1826 0:265 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw',
    '1831 1826 0:282 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k',
    '1832 1823 0:283 / /scratch rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw',
    o.volRow ?? `1833 1823 8:1 ${volPoint} /v rw,relatime master:1 - ext4 /dev/sda1 rw`,
    `1834 1823 8:1 ${data} /x rw,relatime${o.propagation === 'rslave' ? ' master:1' : ''} - ext4 /dev/sda1 rw`,
    `1835 1823 8:1 /var/lib/docker/containers/${id}/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw`,
    `1836 1823 8:1 /var/lib/docker/containers/${id}/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw`,
    `1837 1823 8:1 /var/lib/docker/containers/${id}/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sda1 rw`,
    '1689 1825 0:270 /bus /proc/bus ro,nosuid,nodev,noexec,relatime - proc proc rw',
    '1690 1825 0:270 /fs /proc/fs ro,nosuid,nodev,noexec,relatime - proc proc rw',
    '1691 1825 0:270 /irq /proc/irq ro,nosuid,nodev,noexec,relatime - proc proc rw',
    '1692 1825 0:270 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw',
    '1693 1825 0:270 /sysrq-trigger /proc/sysrq-trigger ro,nosuid,nodev,noexec,relatime - proc proc rw',
    '1698 1825 0:284 / /proc/acpi ro,relatime - tmpfs tmpfs ro',
    '1707 1825 0:271 /null /proc/interrupts rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755',
    '1708 1825 0:271 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755',
    '1709 1825 0:271 /null /proc/keys rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755',
    '1710 1825 0:271 /null /proc/timer_list rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755',
    '1711 1828 0:284 / /sys/firmware ro,relatime - tmpfs tmpfs ro',
    ...(o.extra ?? []),
    '',
  ]
  const vols = { [volName]: { Name: volName, Driver: 'local', Options: null, Mountpoint: volPoint } }
  return { info, vols, mi: rows.join('\n') }
}

function run(o: Opts = {}) {
  const c = container(o)
  return classify(c.info, proj, c.vols, c.mi, hostMi)
}

describe('reviewer R10: every row of the container mount table is judged, not one row per bind', () => {
  it('negative control: the captured clean container (own volume, in-project bind, tmpfs) stays contained', () => {
    expect(run()).toEqual([])
  })

  it('a host mount below an in-project bind source (rbind brings it along) is not contained', () => {
    expect(run({ extra: ['1846 1834 0:25 / /x/sub rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw'] })).not.toEqual([])
  })

  it('a bind with rslave (or shared) propagation is not contained, even before anything is mounted below it', () => {
    expect(run({ propagation: 'rslave' })).not.toEqual([])
    expect(run({ propagation: 'rshared' })).not.toEqual([])
  })

  it('a host mount below an own named volume is not contained', () => {
    expect(run({ extra: ['2826 1833 0:25 / /v/sub rw,nosuid,nodev,noexec,relatime master:5 - tmpfs tmpfs rw'] })).not.toEqual([])
  })

  it("a volume whose kernel row is not the volume's own Mountpoint is not contained", () => {
    expect(run({ volRow: '1833 1823 0:25 / /v rw,relatime - tmpfs tmpfs rw' })).not.toEqual([])
    expect(run({ volRow: '1833 1823 8:1 /var/lib/docker/volumes/victim_store/_data /v rw,relatime - ext4 /dev/sda1 rw' })).not.toEqual([])
  })

  it('a row that no declared mount, tmpfs or runtime default explains is not contained', () => {
    expect(run({ extra: ['1900 1823 0:25 / /mnt/run rw,relatime - tmpfs tmpfs rw'] })).not.toEqual([])
  })
})
