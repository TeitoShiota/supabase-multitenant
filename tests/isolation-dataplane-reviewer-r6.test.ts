import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * Reviewer attack cases, round 6: the mount-table allowlist compares each bind/volume row against a
 * REFERENCE location (device + fs-relative path) taken from the host's current mount table. A host mount
 * AT the reference itself (the tenant's project dir, an ancestor of it inside the tenant's own dir, or a
 * volume's Mountpoint) moves the reference along with the container row, so both agree and the container
 * is classified contained. All measured live (Docker 29.10.2, alpine:3, the branch's real
 * `mounts_docker_sock` fed the container's real /proc/<pid>/mountinfo and volume inspect):
 *
 * 1. `mount --bind /run <volume Mountpoint>` (+ make-private) before start, `-v <slug>_store:/v`:
 *    `test -S /v/docker.sock` rc=0. Container row `0:25 / /v`, host row `0:25 / <Mountpoint>`. Contained.
 * 2. `mount --bind <victim>/projects/victim/docker <attacker project dir>` before start, bind
 *    `<attacker>/volumes/data:/x`: the victim's canary is readable at /x. Container row
 *    `8:1 <victim>/volumes/data /x`. Contained.
 * 3. `mount --bind /run <attacker project dir>`, bind `<attacker project dir>:/x`: socket inside rc=0.
 *    Contained.
 * Control (round-4 check still holds): the same /run mount AT `<project>/volumes/data` is flagged.
 *
 * Class fix: the reference for a tenant path must not come from a host mount whose mount point sits at or
 * below the tenant's own dir (`projects/<slug>`) or at or below a volume's own dir. A separate disk for
 * DATA_PATH, for `projects/` or for the docker data-root is a correct deployment and stays contained.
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

const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r11-')))
const slug = 'acme'
const slugDir = path.join(base, 'projects', slug)
const proj = path.join(slugDir, 'docker')
const data = path.join(proj, 'volumes', 'data')
const victimSlugDir = path.join(base, 'projects', 'victim')
const victim = path.join(victimSlugDir, 'docker')
fs.mkdirSync(data, { recursive: true })
fs.mkdirSync(path.join(victim, 'volumes', 'data'), { recursive: true })
afterAll(() => fs.rmSync(base, { recursive: true, force: true }))

const id = '72dde11a61e2b4252dadd9f0d7336b6354061daa70b1c9373e935059a98bc3f6'
const volName = `${slug}_store`
const volPoint = `/var/lib/docker/volumes/${volName}/_data`
const hostBase = ['22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw', '30 22 0:25 / /run rw shared:5 - tmpfs tmpfs rw']

type Opts = { volRow?: string; dataRow?: string; hostExtra?: string[] }
function run(o: Opts = {}) {
  const info = {
    Id: id,
    Name: `/${slug}-storage`,
    Config: { Labels: { 'com.docker.compose.project': slug, 'com.docker.compose.service': 'storage' } },
    Mounts: [
      { Type: 'volume', Name: volName, Source: volPoint, Destination: '/v', Driver: 'local', Propagation: '' },
      { Type: 'bind', Source: data, Destination: '/x', Propagation: 'rprivate' },
    ],
    HostConfig: { NetworkMode: `${slug}_default`, Binds: [`${volName}:/v`, `${data}:/x`] },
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
    o.volRow ?? `1833 1823 8:1 ${volPoint} /v rw,relatime master:1 - ext4 /dev/sda1 rw`,
    o.dataRow ?? `1834 1823 8:1 ${data} /x rw,relatime - ext4 /dev/sda1 rw`,
    `1835 1823 8:1 /var/lib/docker/containers/${id}/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw`,
    `1836 1823 8:1 /var/lib/docker/containers/${id}/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw`,
    `1837 1823 8:1 /var/lib/docker/containers/${id}/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sda1 rw`,
    '',
  ]
  const vols = { [volName]: { Name: volName, Driver: 'local', Options: null, Mountpoint: volPoint } }
  const hostMi = [...hostBase, ...(o.hostExtra ?? []), ''].join('\n')
  return classify(info, proj, vols, rows.join('\n'), hostMi)
}

describe('reviewer R11: the reference location of a tenant path cannot be moved by a host mount at it', () => {
  it('negative control: the clean container stays contained', () => {
    expect(run()).toEqual([])
  })

  it('negative control: DATA_PATH, projects/ or the docker data-root on their own disks stay contained', () => {
    // DATA_PATH on its own disk
    expect(
      run({
        hostExtra: [`50 22 8:17 / ${base} rw,relatime shared:9 - ext4 /dev/sdb1 rw`],
        dataRow: `1834 1823 8:17 /projects/${slug}/docker/volumes/data /x rw,relatime - ext4 /dev/sdb1 rw`,
      }),
    ).toEqual([])
    // projects/ on its own disk
    expect(
      run({
        hostExtra: [`51 22 8:18 / ${path.join(base, 'projects')} rw,relatime shared:10 - ext4 /dev/sdc1 rw`],
        dataRow: `1834 1823 8:18 /${slug}/docker/volumes/data /x rw,relatime - ext4 /dev/sdc1 rw`,
      }),
    ).toEqual([])
    // docker data-root on its own disk
    expect(
      run({
        hostExtra: ['52 22 8:33 / /var/lib/docker rw,relatime shared:11 - ext4 /dev/sdd1 rw'],
        volRow: `1833 1823 8:33 /volumes/${volName}/_data /v rw,relatime master:11 - ext4 /dev/sdd1 rw`,
      }),
    ).toEqual([])
  })

  it("a host mount AT an own volume's Mountpoint is not contained (live: socket inside)", () => {
    expect(
      run({
        hostExtra: [`60 22 0:25 / ${volPoint} rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw`],
        volRow: '1833 1823 0:25 / /v rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw',
      }),
    ).not.toEqual([])
    // the volume's own dir (one level up) is the volume's too
    expect(
      run({
        hostExtra: [`61 22 0:25 / ${path.dirname(volPoint)} rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw`],
        volRow: '1833 1823 0:25 /_data /v rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw',
      }),
    ).not.toEqual([])
  })

  it("a host bind of another tenant's dir AT the project dir is not contained (live: victim canary read)", () => {
    expect(
      run({
        hostExtra: [`62 22 8:1 ${victim} ${proj} rw,relatime - ext4 /dev/sda1 rw`],
        dataRow: `1834 1823 8:1 ${victim}/volumes/data /x rw,relatime - ext4 /dev/sda1 rw`,
      }),
    ).not.toEqual([])
    // the same one level up, at projects/<slug>
    expect(
      run({
        hostExtra: [`63 22 8:1 ${victimSlugDir} ${slugDir} rw,relatime - ext4 /dev/sda1 rw`],
        dataRow: `1834 1823 8:1 ${victim}/volumes/data /x rw,relatime - ext4 /dev/sda1 rw`,
      }),
    ).not.toEqual([])
  })

  it('a host /run mount AT the project dir is not contained (live: socket inside)', () => {
    expect(
      run({
        hostExtra: [`64 22 0:25 / ${proj} rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw`],
        dataRow: '1834 1823 0:25 /volumes/data /x rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw',
      }),
    ).not.toEqual([])
  })
})
