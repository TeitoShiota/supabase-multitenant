#!/usr/bin/env python3
"""Data-plane tenant isolation checks against a live preview (scripts/ail-preview).

Creates two tenants through the panel API, then proves from INSIDE Docker that:
  * tenant A's database password does not open tenant B's database (and B's own works),
  * tenant A's anon / service_role JWTs are refused by tenant B's PostgREST and GoTrue (B's own are accepted),
  * tenant B's database is not reachable at all from tenant A's network,
  * no tenant container mounts docker.sock, runs privileged, or shares the host's pid/network namespace,
  * a tenant container cannot reach an Envoy admin port on its network gateway.

Secrets (passwords, keys) are read in-process and handed to probes through the environment of
`docker run -e NAME`; they are never printed, written to the report, or put on a command line.

    tests/isolation/dataplane/dataplane.py --report reports/isolation/<date>-dataplane.json
    tests/isolation/dataplane/dataplane.py --selftest          # pure logic, no Docker
"""
import argparse
import errno
import http.cookiejar
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PANEL_HOST = os.environ.get('SMT_ISOLATION_PANEL_HOST', 'panel.127-0-0-1.sslip.io')
PANEL_PORT = int(os.environ.get('SMT_ISOLATION_PANEL_PORT', '3543'))
PROBE_IMAGE = os.environ.get('SMT_ISOLATION_PROBE_IMAGE', 'postgres:16-alpine')
DATA_DIR = ''   # the preview's data dir, set in main()
# Compose services of every group (src/lib/service-groups.ts): all of them must be running when probed.
EXPECTED_SERVICES = ('db', 'auth', 'rest', 'realtime', 'storage', 'imgproxy', 'functions', 'studio', 'meta')

results: list[dict] = []
secrets: set[str] = set()


def scrub(text: str) -> str:
    for s in sorted(secrets, key=len, reverse=True):
        if s:
            text = text.replace(s, '<secret>')
    return text


def record(name: str, ok: bool, detail: str = '', skip: bool = False) -> bool:
    """Record one check. `skip` = the probe could not run: reported as SKIP, never as a pass or a failure."""
    status = 'skip' if skip else ('pass' if ok else 'fail')
    results.append({'name': name, 'ok': bool(ok) or skip, 'status': status, 'detail': scrub(detail)[:300]})
    label = {'pass': 'PASS', 'fail': 'FAIL', 'skip': 'SKIP'}[status]
    print(f"{label}  {name}{' (' + scrub(detail)[:160] + ')' if detail else ''}", flush=True)
    return bool(ok) and not skip


# --------------------------------------------------------------------------- pure classifiers
def http_status(output: str) -> int | None:
    """First `HTTP/x.y NNN` status line of wget -S output."""
    m = re.search(r'HTTP/\d(?:\.\d)?\s+(\d{3})', output)
    return int(m.group(1)) if m else None


def db_login_state(rc: int, output: str) -> str:
    """'ok' | 'denied' (credentials refused) | 'unreachable' (never reached a server) | 'error'."""
    if rc == 0:
        return 'ok'
    low = output.lower()
    if 'password authentication failed' in low or 'authentication failed' in low:
        return 'denied'
    if any(x in low for x in ('could not translate host name', 'bad address', 'timeout expired', 'connection refused', 'no route to host', 'could not connect', 'name does not resolve')):
        return 'unreachable'
    return 'error'


# What a tenant container may have. Everything else is a finding: the classifier is an ALLOWLIST, so a
# way of reaching the daemon, the runtime or the host that nobody has thought of yet is flagged by default
# instead of being missed because its name is not on a list.
#
#   bind mount      source inside the tenant's own project dir (`<data>/projects/<slug>/docker/...`), nothing else
#   volume          a `<slug>_*` volume of the local driver without options (options like o=bind,device=/var/run
#                   turn a "volume" into a host directory), or an anonymous image volume (64 hex)
#   tmpfs           anything
#   everything else (devices, device cgroup rules, added capabilities, security options, runtime, host or
#   joined namespaces, volumes-from, privileged, sysctls, cgroup parent) must be absent or the default.
ANON_VOLUME = re.compile(r'[0-9a-f]{64}')
DEFAULT_CAPS = {'CHOWN', 'DAC_OVERRIDE', 'FSETID', 'FOWNER', 'MKNOD', 'NET_RAW', 'SETGID', 'SETUID', 'SETFCAP',
                'SETPCAP', 'NET_BIND_SERVICE', 'SYS_CHROOT', 'KILL', 'AUDIT_WRITE'}
NO_NEW_PRIVS = re.compile(r'no-new-privileges(:|=)?(true|false)?$')


def exec_state(rc: int) -> str:
    """Outcome of `docker exec <c> test -e <path>`: the test ran and the path exists / does not, or it never ran.

    rc 126 (not executable) and 127 (not found) mean the image has no `test`/`sh` (distroless, PostgREST,
    Studio ...): that says nothing about the path, so it is a skip, not an absence.
    """
    if rc == 0:
        return 'present'
    if rc == 1:
        return 'absent'
    return 'cannot-run'


def _norm(path: str) -> str | None:
    """Absolute, `.`/`..`-free form of a path, or None when it is not absolute or climbs out of /."""
    if not path or not path.startswith('/') or '\x00' in path:
        return None
    parts: list[str] = []
    for seg in path.split('/'):
        if seg in ('', '.'):
            continue
        if seg == '..':
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return '/' + '/'.join(parts)


def resolve_strict(path: str) -> str:
    """The host's own view of `path`: every link followed component by component with kernel rules
    (`..` after a link climbs from the link's target), or OSError when it cannot be judged.

    Unlike os.path.realpath this refuses what it cannot resolve: a component the probe may not search
    (EACCES), a loop, a dangling link, a non-directory in the middle. A remainder that does not exist
    and was never reached through a link is fine (Docker creates it) and is normalised lexically."""
    if not path or not path.startswith('/') or '\x00' in path:
        raise OSError(errno.EINVAL, 'not an absolute path', path)
    cur: list[str] = []
    todo: list[tuple[str, bool]] = [(seg, False) for seg in path.split('/')]
    links = 0
    while todo:
        seg, via_link = todo.pop(0)
        if seg in ('', '.'):
            continue
        if seg == '..':
            if cur:
                cur.pop()
            continue
        probe = '/' + '/'.join(cur + [seg])
        try:
            st = os.lstat(probe)
        except FileNotFoundError:
            if via_link:
                raise  # a link that points nowhere cannot be judged
            cur.append(seg)
            for rest, _ in todo:
                if rest in ('', '.'):
                    continue
                if rest == '..':
                    if cur:
                        cur.pop()
                else:
                    cur.append(rest)
            return '/' + '/'.join(cur)
        if stat.S_ISLNK(st.st_mode):
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, 'too many links', path)
            target = os.readlink(probe)
            if target.startswith('/'):
                cur = []
            todo = [(t, True) for t in target.split('/')] + todo
        else:
            if todo and any(t not in ('', '.') for t, _ in todo) and not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, 'not a directory', probe)
            cur.append(seg)
    return '/' + '/'.join(cur)


def _unescape_mi(field: str) -> str:
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), field)


def parse_mountinfo(text: str) -> list[dict]:
    """Rows of a /proc/<pid>/mountinfo: dev (major:minor), root (path inside that filesystem), mount point,
    per-mount options, optional propagation fields (`shared:N`, `master:N`) and the filesystem type."""
    rows = []
    for line in (text or '').splitlines():
        f = line.split(' ')
        if len(f) >= 5 and re.fullmatch(r'\d+:\d+', f[2]):
            optional: list[str] = []
            fstype = ''
            if '-' in f[6:]:
                k = f.index('-', 6)
                optional = f[6:k]
                fstype = f[k + 1] if len(f) > k + 1 else ''
            rows.append({'dev': f[2], 'root': _unescape_mi(f[3]), 'point': _unescape_mi(f[4]),
                         'opts': f[5].split(',') if len(f) > 5 else [], 'optional': optional, 'fstype': fstype})
    return rows


def _host_fs_location(real_dir: str, host_rows: list[dict]) -> tuple[str, str] | None:
    """(device, path inside that filesystem) of a host directory, from the host's own mount table."""
    best = None
    for r in host_rows:
        pt = r['point']
        if pt == '/' or real_dir == pt or real_dir.startswith(pt.rstrip('/') + '/'):
            if best is None or len(pt) >= len(best['point']):
                best = r
    if best is None:
        return None
    rel = real_dir if best['point'] == '/' else real_dir[len(best['point']):]
    return best['dev'], ((best['root'].rstrip('/') + rel) or '/')


def _anchor_mount_problems(host_rows: list[dict], anchor: str, what: str) -> list[str]:
    """Findings for every host mount whose mount point is `anchor` or below it (whole-segment compare)."""
    return [f"host mount {r['dev']}:{r['root']} at {r['point']} sits at or below {anchor} ({what}); "
            'the reference location of that tree cannot be trusted'
            for r in host_rows if _under(r['point'], anchor)]


# Rows the container runtime puts into every container (runc defaults). Anything else in the container's
# mount table must be explained by a declared mount of the tenant, otherwise it is a finding.
RUNTIME_FS_ROWS = {'/proc': {'proc'}, '/dev': {'tmpfs'}, '/dev/pts': {'devpts'}, '/dev/console': {'devpts'},
                   '/sys': {'sysfs'}, '/dev/mqueue': {'mqueue'}, '/dev/shm': {'tmpfs'}}
MASKED_PROC_SYS = ('/proc/bus', '/proc/fs', '/proc/irq', '/proc/sys', '/proc/sysrq-trigger')  # ro re-mounts of /proc
MASKED_FILES = ('/proc/interrupts', '/proc/kcore', '/proc/keys', '/proc/latency_stats', '/proc/timer_list',
                '/proc/timer_stats', '/proc/sched_debug')  # bind of /dev/null (a file on the /dev tmpfs)
MASKED_DIRS = ('/proc/acpi', '/proc/asound', '/proc/scsi', '/sys/firmware', '/sys/devices/virtual/powercap')  # ro tmpfs
ETC_ROWS = {'/etc/hostname': 'hostname', '/etc/hosts': 'hosts', '/etc/resolv.conf': 'resolv.conf'}
SAFE_PROPAGATION = ('', 'private', 'rprivate')


def _runtime_row_ok(r: dict, dev_of: dict[str, str], init: bool = False) -> bool:
    """Is this row one of the container runtime's own (proc, dev, sys, masks, cgroup)? Allowlist by
    mount point AND filesystem type AND source, so a host mount placed at a runtime path is still refused."""
    pt, fs = r['point'], r['fstype']
    if pt in ('/sbin/docker-init', '/usr/sbin/docker-init'):  # the injected init of `init: true`, never otherwise
        return init and fs != 'tmpfs' and r['root'].rsplit('/', 1)[-1] == 'docker-init'
    if pt in RUNTIME_FS_ROWS:
        return fs in RUNTIME_FS_ROWS[pt] and r['root'] == '/'
    if pt == '/sys/fs/cgroup':
        return fs in ('cgroup', 'cgroup2', 'tmpfs') and 'ro' in r['opts']
    if pt.startswith('/sys/fs/cgroup/'):
        return fs == 'cgroup' and 'ro' in r['opts']
    if pt in MASKED_PROC_SYS:
        return fs == 'proc' and r['dev'] == dev_of.get('/proc') and 'ro' in r['opts']
    if pt in MASKED_FILES:
        return fs == 'tmpfs' and r['root'] == '/null' and r['dev'] == dev_of.get('/dev')
    if pt in MASKED_DIRS:
        return fs == 'tmpfs' and r['root'] == '/' and 'ro' in r['opts']
    return False


def mountinfo_problems(inspect: dict, real_root: str | None, container_mountinfo: str, host_mountinfo: str,
                       volume_info: dict | None = None) -> list[str]:
    """What the kernel actually mounted (links, host bind mounts, retargets and rbind children included), judged
    by allowlist over EVERY row of the container's mount table. Each row must be the root, a runtime default,
    a declared tmpfs, one of the container's own /etc files, or the one row of a declared bind/volume that is
    exactly that mount's own source (same device, same fs-relative path). A row below a declared destination
    is a host mount that came along with the rbind; any other row is unexplained. Bind and volume mounts must
    also be private. The container's own mount table is the ground truth, not `docker inspect`."""
    host_rows = parse_mountinfo(host_mountinfo)
    loc = _host_fs_location(real_root, host_rows) if real_root else None
    rows = parse_mountinfo(container_mountinfo)
    bad: list[str] = []
    # The reference (device + fs-relative path) of a tenant path is read from the host's CURRENT mount table.
    # A host mount whose mount point sits at or below the tenant's own dir (`projects/<slug>`) or a volume's
    # own dir moves that reference together with the container's row, so both agree and a foreign tree
    # passes. No such mount may exist. Mounts ABOVE those dirs (own disk for DATA_PATH, projects/ or the
    # docker data-root) are a normal deployment and stay allowed.
    if real_root:
        bad.extend(_anchor_mount_problems(host_rows, os.path.dirname(real_root), "the tenant's own dir"))
    seen_vol_dirs: set[str] = set()
    for m in inspect.get('Mounts') or []:
        if (m.get('Type') or '') != 'volume':
            continue
        vi = (volume_info or {}).get(m.get('Name') or '') or {}
        point = _norm(vi.get('Mountpoint') or m.get('Source') or '')
        if not point:
            continue
        vol_dir = os.path.dirname(point) if os.path.basename(point) == '_data' else point
        if vol_dir not in seen_vol_dirs:
            seen_vol_dirs.add(vol_dir)
            bad.extend(_anchor_mount_problems(host_rows, vol_dir, f"volume {m.get('Name') or point}"))
    if loc is None:
        bad.append('cannot locate the project dir in the host mount table')
    dev, fsroot = loc if loc else ('', '')
    dev_of = {r['point']: r['dev'] for r in rows}

    cid = inspect.get('Id') or ''
    cid_re = re.escape(cid) if cid else '[0-9a-f]{64}'
    declared: dict[str, dict] = {}
    tmpfs_dests = set((inspect.get('HostConfig') or {}).get('Tmpfs') or {})
    for m in inspect.get('Mounts') or []:
        typ, dst = m.get('Type') or 'bind', m.get('Destination') or ''
        if typ == 'tmpfs':
            tmpfs_dests.add(dst)
        elif typ == 'bind':
            try:
                want = _host_fs_location(resolve_strict(m.get('Source') or ''), host_rows)
            except (OSError, RuntimeError, ValueError):
                want = None
            declared[dst] = {'kind': 'bind', 'want': want, 'prop': m.get('Propagation') or ''}
        elif typ == 'volume':
            vi = (volume_info or {}).get(m.get('Name') or '') or {}
            point = vi.get('Mountpoint') or m.get('Source') or ''
            want = _host_fs_location(point, host_rows) if _norm(point) else None
            declared[dst] = {'kind': 'volume', 'want': want, 'prop': m.get('Propagation') or ''}
    for dst, d in declared.items():
        if d['prop'] not in SAFE_PROPAGATION:
            bad.append(f"{d['kind']} {dst}: propagation {d['prop']} (only private is allowed)")

    used: set[int] = set()
    for dst, d in declared.items():
        hits = [i for i, r in enumerate(rows) if r['point'] == dst]
        if not hits:
            bad.append(f"{d['kind']} {dst}: not in the container mount table")
            continue
        i = hits[-1]  # a later mount at the same point shadows an earlier one
        used.add(i)
        r = rows[i]
        if d['want'] is None:
            bad.append(f"{d['kind']} {dst}: its source cannot be located in the host mount table")
        elif (r['dev'], r['root']) != d['want']:
            bad.append(f"{d['kind']} {dst}: kernel mounted {r['dev']}:{r['root']}, not its source ({d['want'][0]}:{d['want'][1]})")
        elif d['kind'] == 'bind' and loc and not (r['dev'] == dev and _under(r['root'], fsroot)):
            bad.append(f"bind {dst}: kernel mounted {r['dev']}:{r['root']}, not inside the project dir ({dev}:{fsroot})")
        # a named volume's own row carries the daemon's default (master:N) in a captured clean container; the
        # rows below it are what matters there. A bind must be private.
        if d['kind'] == 'bind' and any(o.startswith(('shared:', 'master:', 'propagate_from:', 'unbindable')) for o in r['optional']):
            bad.append(f'{d["kind"]} {dst}: not a private mount ({" ".join(r["optional"])})')
    for i, r in enumerate(rows):
        if i in used:
            continue
        pt = r['point']
        if pt == '/':
            continue
        if pt in tmpfs_dests and pt not in declared and r['fstype'] == 'tmpfs' and r['root'] == '/':
            continue
        if pt in ETC_ROWS and re.search(rf'/containers/{cid_re}/{re.escape(ETC_ROWS[pt])}$', r['root']):
            continue
        if pt not in declared and _runtime_row_ok(r, dev_of, bool((inspect.get('HostConfig') or {}).get('Init'))):
            continue
        below = [d for d in list(declared) + sorted(tmpfs_dests) if d != pt and _under(pt, d)]
        why = f'below {below[0]} (came along with that mount)' if below else 'not explained by any declared mount'
        bad.append(f"mount table row {r['dev']}:{r['root']} at {pt} ({r['fstype'] or '?'}): {why}")
    return bad


def _slug_of(inspect: dict, project_dir: str | None) -> str | None:
    """The tenant's project slug: compose project label, else the given project dir, else the name prefix."""
    labels = (inspect.get('Config') or {}).get('Labels') or {}
    if labels.get('com.docker.compose.project'):
        return labels['com.docker.compose.project']
    if project_dir:
        return project_dir.rstrip('/').split('/')[-2] if project_dir.rstrip('/').endswith('/docker') else None
    name = (inspect.get('Name') or '').lstrip('/')
    return name.split('-', 1)[0] if '-' in name else None


def _project_root(inspect: dict, project_dir: str | None, slug: str | None) -> str | None:
    """Where this tenant's bind mounts may come from. A caller that knows the data dir passes it; the
    fallback derives `<base>/projects/<slug>/docker` from the container's own binds (only for unit tests)."""
    if project_dir:
        return _norm(project_dir)
    if not slug:
        return None
    sources = [m.get('Source') or '' for m in inspect.get('Mounts') or [] if m.get('Type') in (None, 'bind')]
    sources += [str(b).split(':', 1)[0] for b in (inspect.get('HostConfig') or {}).get('Binds') or []]
    for raw in sources:
        src = _norm(raw)
        if src:
            hit = re.match(rf'^(/(?:[^/]+/)*projects/{re.escape(slug)}/docker)(?:/|$)', src)
            if hit:
                return hit.group(1)
    return None


def _under(path: str | None, root: str | None) -> bool:
    return bool(path and root and (path == root or path.startswith(root.rstrip('/') + '/')))


def _volume_problem(name: str, slug: str | None, volume_info: dict | None) -> str | None:
    """Why a named/anonymous volume is not a plain tenant volume (None = fine)."""
    info = (volume_info or {}).get(name)
    if info is not None:
        if (info.get('Driver') or 'local') != 'local':
            return f"volume {name} uses driver {info.get('Driver')}"
        if info.get('Options'):
            return f'volume {name} has options (a host directory in disguise)'
    if ANON_VOLUME.fullmatch(name or ''):
        return None
    if slug and (name or '').startswith(slug + '_'):
        return None
    return f'volume {name or "?"} is not one of this tenant\'s own volumes'


def mounts_docker_sock(inspect: dict, project_dir: str | None = None, volume_info: dict | None = None,
                       mountinfo: str | None = None, host_mountinfo: str | None = None) -> list[str]:
    """Why a tenant container is NOT contained (empty list = contained), by allowlist.

    `project_dir` is the tenant's own `<data>/projects/<slug>/docker` when the caller knows it;
    `volume_info` maps volume name -> `docker volume inspect` output so options/driver can be judged.
    `mountinfo` is the container's /proc/<pid>/mountinfo (live runs always pass it): every bind is then also
    checked against what the kernel really mounted, which sees host bind mounts below the project dir and
    links retargeted after start. `host_mountinfo` defaults to this process's /proc/self/mountinfo.
    """
    bad: list[str] = []
    host = inspect.get('HostConfig') or {}
    slug = _slug_of(inspect, project_dir)
    root = _project_root(inspect, project_dir, slug)

    real_root: str | None = None
    if root:
        try:
            real_root = resolve_strict(root)
        except (OSError, RuntimeError, ValueError) as e:
            bad.append(f'project dir {root} cannot be resolved ({getattr(e, "strerror", None) or e})')
        else:
            # The root itself is judged: `<data>/projects/<slug>/docker` must still BE this tenant's dir
            # once its links are followed. A slug or docker dir linking to /var/run or to another tenant
            # would otherwise make every bind under it look contained.
            if slug and not real_root.endswith(f'/projects/{slug}/docker'):
                bad.append(f"project dir {root} resolves to {real_root}, not this tenant's own dir")
                real_root = None

    def check_bind(src: str, label: str) -> None:
        # The daemon follows symlinks on the host, so judge the path as written (normalised) AND as
        # resolved there, both against the resolved project dir. Anything the probe cannot resolve
        # (no search permission, loop, dangling link) is refused, never judged as written.
        written = _norm(src)
        try:
            resolved = resolve_strict(src) if written else None
        except (OSError, RuntimeError, ValueError) as e:
            bad.append(f'{label} {src} (cannot be resolved: {getattr(e, "strerror", None) or e})')
            return
        # lexical form: under the project dir as written, or as its resolved form (a symlinked project root)
        lexical_ok = _under(written, root) or _under(written, real_root)
        if not (lexical_ok and _under(resolved, real_root)):
            bad.append(f'{label} {src}' + (f' (resolves to {resolved})' if resolved and resolved != written else ''))

    for m in inspect.get('Mounts') or []:
        typ = m.get('Type') or 'bind'
        src, dst = m.get('Source') or '', m.get('Destination')
        if typ == 'bind':
            check_bind(src, f'mount (outside the tenant project dir) {dst} <-')
        elif typ == 'volume':
            why = _volume_problem(m.get('Name') or '', slug, volume_info)
            if why:
                bad.append(f'mount {dst}: {why}')
        elif typ != 'tmpfs':
            bad.append(f'mount of type {typ} -> {dst}')
    for b in host.get('Binds') or []:
        src = str(b).split(':', 1)[0]
        if src.startswith('/'):
            check_bind(src, 'bind (outside the tenant project dir)')
        else:
            why = _volume_problem(src, slug, volume_info)
            if why:
                bad.append(f'bind {b}: {why}')
    if mountinfo is not None:
        # Ground truth from the kernel: what each bind really is, whatever links, host mounts or
        # retargets did to the path after `docker inspect` was taken.
        if host_mountinfo is None:
            try:
                with open('/proc/self/mountinfo', encoding='utf-8', errors='replace') as fh:
                    host_mountinfo = fh.read()
            except OSError:
                host_mountinfo = ''
        bad.extend(mountinfo_problems(inspect, real_root, mountinfo, host_mountinfo, volume_info))
    if host.get('VolumesFrom'):
        bad.append(f"volumes-from {host.get('VolumesFrom')}")
    for e in (inspect.get('Config') or {}).get('Env') or []:
        if e.upper().startswith(('DOCKER_HOST=', 'CONTAINER_HOST=', 'CONTAINERD_ADDRESS=')):
            bad.append(f"env {e.split('=', 1)[0]}")
    if host.get('Privileged'):
        bad.append('privileged')
    for key, label in (('PidMode', 'pid'), ('NetworkMode', 'network'), ('IpcMode', 'ipc'), ('UsernsMode', 'userns'),
                       ('UTSMode', 'uts'), ('CgroupnsMode', 'cgroupns')):
        if (host.get(key) or '') == 'host':
            bad.append(f'{label}=host')
    for key, label in (('PidMode', 'pid'), ('NetworkMode', 'network'), ('IpcMode', 'ipc')):
        mode = host.get(key) or ''
        if mode.startswith('container:'):
            bad.append(f'{label} joined to another container ({mode})')
    # Allowed values of the remaining mode fields; anything else is a finding, named or not.
    for key, label, allowed in (('PidMode', 'pid', ('', 'private')), ('UsernsMode', 'userns', ('', 'private')),
                                ('UTSMode', 'uts', ('', 'private')), ('CgroupnsMode', 'cgroupns', ('', 'private')),
                                ('IpcMode', 'ipc', ('', 'private', 'shareable', 'none'))):
        mode = host.get(key) or ''
        if mode not in allowed and mode != 'host' and not mode.startswith('container:'):
            bad.append(f'{label} mode {mode}')
    net = host.get('NetworkMode') or ''
    if net and net not in ('host',) and not net.startswith('container:') and not (slug and net.startswith(slug + '_')):
        bad.append(f'network {net} is not the tenant network')
    # Every attached network, not only the one the container was created with: `docker network connect`
    # adds another one that HostConfig.NetworkMode never shows.
    attached = (inspect.get('NetworkSettings') or {}).get('Networks') or {}
    for name in sorted(attached):
        if not (slug and name.startswith(slug + '_')):
            bad.append(f'attached to network {name}, not the tenant network')
    for cap in host.get('CapAdd') or []:
        # Adding one of Docker's default capabilities changes nothing; everything else is a finding.
        if str(cap).upper().removeprefix('CAP_') not in DEFAULT_CAPS:
            bad.append(f'cap {cap}')
    for opt in host.get('SecurityOpt') or []:
        if not NO_NEW_PRIVS.fullmatch(str(opt).replace(' ', '').lower()):
            bad.append(f'security-opt {opt}')
    for d in host.get('Devices') or []:
        bad.append(f"device {d.get('PathOnHost')}")
    for r in host.get('DeviceCgroupRules') or []:
        bad.append(f'device cgroup rule {r}')
    if host.get('DeviceRequests'):
        bad.append('device requests')
    if (host.get('Runtime') or 'runc') != 'runc':
        bad.append(f"runtime {host.get('Runtime')}")
    if host.get('Sysctls'):
        bad.append('sysctls ' + ','.join(sorted(host['Sysctls'])))
    if host.get('CgroupParent'):
        bad.append(f"cgroup parent {host.get('CgroupParent')}")
    if host.get('MaskedPaths') == [] or host.get('ReadonlyPaths') == []:
        bad.append('masked/readonly kernel paths removed')
    return bad


def selftest() -> int:
    assert http_status('HTTP/1.1 401 Unauthorized') == 401
    assert http_status('  HTTP/1.0 200 OK\n') == 200
    assert http_status('wget: bad address') is None
    assert db_login_state(0, '') == 'ok'
    assert db_login_state(2, 'FATAL:  password authentication failed for user "postgres"') == 'denied'
    assert db_login_state(2, 'psql: error: could not translate host name "x" to address') == 'unreachable'
    assert db_login_state(2, 'connection to server at "x" failed: Connection refused') == 'unreachable'
    assert db_login_state(2, 'something odd') == 'error'
    assert mounts_docker_sock({}) == []
    assert mounts_docker_sock({'Mounts': [{'Source': '/var/run/docker.sock', 'Destination': '/var/run/docker.sock'}]})
    assert mounts_docker_sock({'HostConfig': {'Privileged': True}}) == ['privileged']
    assert mounts_docker_sock({'HostConfig': {'PidMode': 'host', 'NetworkMode': 'host', 'CapAdd': ['SYS_ADMIN']}}) == ['pid=host', 'network=host', 'cap SYS_ADMIN']
    assert mounts_docker_sock({'HostConfig': {'Binds': ['/var/run/docker.sock:/s']}})
    # Every escape class the reviewer named, plus the neighbours, each must be flagged...
    escapes = {
        '/var/run dir bind': {'Mounts': [{'Type': 'bind', 'Source': '/var/run', 'Destination': '/host/run'}]},
        '/run dir bind': {'Mounts': [{'Type': 'bind', 'Source': '/run', 'Destination': '/r'}]},
        '/var parent bind': {'Mounts': [{'Type': 'bind', 'Source': '/var', 'Destination': '/v'}]},
        'socket renamed in container': {'Mounts': [{'Type': 'bind', 'Source': '/var/run/docker.sock', 'Destination': '/tmp/d'}]},
        'containerd.sock': {'Mounts': [{'Type': 'bind', 'Source': '/run/containerd/containerd.sock', 'Destination': '/c'}]},
        'podman.sock via Binds': {'HostConfig': {'Binds': ['/run/podman/podman.sock:/p']}},
        'host root bind': {'Mounts': [{'Type': 'bind', 'Source': '/', 'Destination': '/host'}]},
        'host root via Binds': {'HostConfig': {'Binds': ['/:/host:ro']}},
        '/proc bind': {'Mounts': [{'Type': 'bind', 'Source': '/proc', 'Destination': '/hp'}]},
        'DOCKER_HOST tcp env': {'Config': {'Env': ['DOCKER_HOST=tcp://172.17.0.1:2375']}},
        'cap NET_ADMIN': {'HostConfig': {'CapAdd': ['NET_ADMIN']}},
        'cap CAP_DAC_READ_SEARCH': {'HostConfig': {'CapAdd': ['CAP_DAC_READ_SEARCH']}},
        'userns host': {'HostConfig': {'UsernsMode': 'host'}},
        'uts host': {'HostConfig': {'UTSMode': 'host'}},
        'seccomp unconfined': {'HostConfig': {'SecurityOpt': ['seccomp=unconfined']}},
        'apparmor unconfined': {'HostConfig': {'SecurityOpt': ['apparmor=unconfined']}},
        'network joined to another container': {'HostConfig': {'NetworkMode': 'container:panel'}},
        'pid joined to another container': {'HostConfig': {'PidMode': 'container:panel'}},
        'device': {'HostConfig': {'Devices': [{'PathOnHost': '/dev/sda'}]}},
    }
    missed = [n for n, i in escapes.items() if not mounts_docker_sock(i)]
    assert not missed, f'escape classes the docker.sock check misses: {missed}'
    # ...and the ordinary things a Supabase tenant does must NOT be flagged (a check that flags
    # everything proves nothing either).
    ordinary = {
        'named volume': {'Name': '/p1-db', 'Mounts': [{'Type': 'volume', 'Name': 'p1_db-config', 'Source': '/var/lib/docker/volumes/p1_db-config/_data', 'Destination': '/etc/postgresql-custom'}]},
        'anonymous image volume': {'Name': '/p1-db', 'Mounts': [{'Type': 'volume', 'Name': 'a' * 64, 'Source': '/var/lib/docker/volumes/x/_data', 'Destination': '/var/lib/x'}]},
        'project bind': {'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/srv/smt/projects/p1/docker/volumes/db', 'Destination': '/docker-entrypoint-initdb.d'}]},
        'project bind via Binds': {'Name': '/p1-kong', 'HostConfig': {'Binds': ['/srv/smt/projects/p1/docker/volumes/api/kong.yml:/home/kong/kong.yml:ro']}},
        'bridge network': {'Name': '/p1-db', 'HostConfig': {'NetworkMode': 'p1_default', 'CapAdd': ['CHOWN'], 'SecurityOpt': ['no-new-privileges:true'], 'Runtime': 'runc'}},
        'ordinary env': {'Config': {'Env': ['POSTGRES_PORT=5432', 'API_URL=http://x']}},
        'empty': {},
    }
    # The allowlist class: each of these hands the container the host or the daemon under no name a list knows.
    more = {
        'volume of the local driver with o=bind (host dir in disguise)': ({'Name': '/p1-db', 'Mounts': [{'Type': 'volume', 'Name': 'p1_sock', 'Destination': '/x'}]}, {'p1_sock': {'Driver': 'local', 'Options': {'o': 'bind', 'device': '/var/run'}}}),
        'volume of another driver': ({'Name': '/p1-db', 'Mounts': [{'Type': 'volume', 'Name': 'p1_n', 'Destination': '/x'}]}, {'p1_n': {'Driver': 'nfs'}}),
        'volume of another tenant': ({'Name': '/p1-db', 'Mounts': [{'Type': 'volume', 'Name': 'p2_data', 'Destination': '/x'}]}, None),
        'bind outside the project dir (/dev)': ({'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/dev', 'Destination': '/d'}]}, None),
        'bind /etc': ({'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/etc', 'Destination': '/d'}]}, None),
        'bind /root': ({'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/root', 'Destination': '/d'}]}, None),
        'bind /var/lib/docker/containers': ({'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/var/lib/docker/containers', 'Destination': '/d'}]}, None),
        'Binds written /var/./run': ({'Name': '/p1-db', 'HostConfig': {'Binds': ['/var/./run:/r']}}, None),
        'Binds climbing out of the project dir': ({'Name': '/p1-db', 'Mounts': [{'Type': 'bind', 'Source': '/srv/smt/projects/p1/docker/../../../../var/run', 'Destination': '/d'}]}, None),
        'device cgroup rule': ({'HostConfig': {'DeviceCgroupRules': ['b *:* rwm']}}, None),
        'SELinux label=disable': ({'HostConfig': {'SecurityOpt': ['label=disable']}}, None),
        'custom runtime': ({'HostConfig': {'Runtime': 'sysbox-runc'}}, None),
        'volumes-from another container': ({'HostConfig': {'VolumesFrom': ['panel']}}, None),
        'network of another tenant': ({'Name': '/p1-db', 'HostConfig': {'NetworkMode': 'p2_default'}}, None),
        'sysctl': ({'HostConfig': {'Sysctls': {'kernel.core_pattern': '|/x'}}}, None),
        'unknown mount type': ({'Mounts': [{'Type': 'npipe', 'Source': 'x', 'Destination': '/d'}]}, None),
        'unknown pid mode': ({'HostConfig': {'PidMode': 'weird'}}, None),
    }
    still_contained = [n for n, (i, v) in more.items() if not mounts_docker_sock(i, volume_info=v)]
    assert not still_contained, f'allowlist misses: {still_contained}'
    flagged = {n: mounts_docker_sock(i) for n, i in ordinary.items() if mounts_docker_sock(i)}
    assert not flagged, f'ordinary tenant config flagged: {flagged}'
    # bind sources are judged as the host resolves them (real symlinks in a scratch tree)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        proj = os.path.join(os.path.realpath(tmp), 'projects', 'p1', 'docker')
        os.makedirs(os.path.join(proj, 'volumes', 'data'))
        os.makedirs(os.path.join(proj, 'links'))
        os.symlink('/var/run', os.path.join(proj, 'volumes', 'run'))
        os.symlink('/var', os.path.join(proj, 'links', 'v'))
        os.symlink('/var/run/docker.sock', os.path.join(proj, 'volumes', 'sock'))
        os.symlink('../' * 12 + 'etc', os.path.join(proj, 'volumes', 'rel'))
        os.symlink(os.path.join(proj, 'volumes', 'data'), os.path.join(proj, 'volumes', 'inner'))

        def bind(src: str, nets=('p1_default',)) -> dict:
            return {'Name': '/p1-x', 'Config': {'Labels': {'com.docker.compose.project': 'p1'}},
                    'Mounts': [{'Type': 'bind', 'Source': src, 'Destination': '/x'}],
                    'HostConfig': {'NetworkMode': 'p1_default'}, 'NetworkSettings': {'Networks': {n: {} for n in nets}}}
        for name, src in (('symlink to /var/run', 'volumes/run'), ('symlinked ancestor', 'links/v/run'),
                          ('file link to the socket', 'volumes/sock'), ('relative climbing link', 'volumes/rel')):
            assert mounts_docker_sock(bind(os.path.join(proj, src)), project_dir=proj), f'symlink escape missed: {name}'
        for name, src in (('plain bind', 'volumes/data'), ('link that stays inside', 'volumes/inner')):
            assert not mounts_docker_sock(bind(os.path.join(proj, src)), project_dir=proj), f'false positive: {name}'
        assert not mounts_docker_sock(bind(os.path.join(proj, 'volumes', 'not-yet-created')), project_dir=proj)
        # path identity, lexical AND resolved: dangling/looping links, '..' after a link, intermediate links
        os.symlink(os.path.join(proj, 'volumes', 'gone'), os.path.join(proj, 'volumes', 'dangling'))
        os.symlink(os.path.join(proj, 'volumes', 'loop2'), os.path.join(proj, 'volumes', 'loop1'))
        os.symlink(os.path.join(proj, 'volumes', 'loop1'), os.path.join(proj, 'volumes', 'loop2'))
        os.makedirs(os.path.join(proj, 'volumes', 'x'))
        os.symlink('/var/run', os.path.join(proj, 'volumes', 'x', 'hop'))
        for name, src in (('dangling leaf', 'volumes/dangling'), ('dangling intermediate', 'volumes/dangling/sub'),
                          ('looping link', 'volumes/loop1'), ('looping intermediate', 'volumes/loop1/sub'),
                          ('.. after a link (lexically inside, really /var)', 'volumes/x/hop/../zz'),
                          ('.. after a link to the socket dir', 'volumes/run/../run/docker.sock'),
                          ('intermediate link then file', 'volumes/run/docker.sock'),
                          ('the project dir parent', '..'), ('outside sibling by ..', '../../../..')):
            assert mounts_docker_sock(bind(os.path.join(proj, src)), project_dir=proj), f'path identity escape missed: {name}'
        # symlinked project root: binds written through the link or through the real path are both inside
        link_root = os.path.join(os.path.realpath(tmp), 'rootlink')
        os.symlink(os.path.join(os.path.realpath(tmp), 'projects', 'p1', 'docker'), link_root)
        assert not mounts_docker_sock(bind(os.path.join(link_root, 'volumes', 'data')), project_dir=link_root)
        assert not mounts_docker_sock(bind(os.path.join(proj, 'volumes', 'data')), project_dir=link_root)
        # written outside the (differently spelled) root but resolving inside: refused, a link that can be
        # retargeted after the check is not evidence of containment (conservative: a loud false positive)
        assert mounts_docker_sock(bind(os.path.join(link_root, 'volumes', 'data')), project_dir=proj)
        assert mounts_docker_sock(bind(os.path.join(link_root, 'volumes', 'run')), project_dir=link_root)
        assert mounts_docker_sock(bind('/var/run'), project_dir=link_root)
    # strict resolution (class: a path judged in one form, or judged as written when it cannot be resolved)
    with tempfile.TemporaryDirectory() as tmp2:
        t2 = os.path.realpath(tmp2)
        os.makedirs(os.path.join(t2, 'a', 'b'))
        os.symlink('/var/run', os.path.join(t2, 'a', 'runlink'))
        os.symlink('loop2', os.path.join(t2, 'loop1'))
        os.symlink('loop1', os.path.join(t2, 'loop2'))
        os.symlink('nowhere', os.path.join(t2, 'dangle'))
        open(os.path.join(t2, 'file'), 'w').close()
        assert resolve_strict(os.path.join(t2, 'a', 'b')) == os.path.join(t2, 'a', 'b')
        assert resolve_strict(os.path.join(t2, 'a', 'new', 'deeper')) == os.path.join(t2, 'a', 'new', 'deeper')
        assert resolve_strict(os.path.join(t2, 'a', 'new', '..', 'c')) == os.path.join(t2, 'a', 'c')
        assert resolve_strict(os.path.join(t2, 'a', 'runlink')) == os.path.realpath('/var/run')
        # '..' after a link climbs from the link's target, as the kernel does
        assert resolve_strict(os.path.join(t2, 'a', 'runlink', '..')) == os.path.dirname(os.path.realpath('/var/run'))
        for bad_path in (os.path.join(t2, 'loop1'), os.path.join(t2, 'dangle'), os.path.join(t2, 'dangle', 'x'),
                         os.path.join(t2, 'file', 'x'), 'relative/path', '', '/a\x00b'):
            try:
                resolve_strict(bad_path)
            except OSError:
                pass
            else:
                raise AssertionError(f'resolve_strict accepted {bad_path!r}')
        # a component the probe may not search: refuse (os.path.realpath would return the path as written)
        if os.getuid() != 0:
            locked = os.path.join(t2, 'a', 'locked')
            os.makedirs(locked)
            os.symlink('/var/run', os.path.join(locked, 'run'))
            os.chmod(locked, 0)
            try:
                for p in (os.path.join(locked, 'run'), os.path.join(locked, 'run', 'docker.sock'), os.path.join(locked, 'x')):
                    try:
                        resolve_strict(p)
                    except OSError:
                        pass
                    else:
                        raise AssertionError(f'resolve_strict accepted unsearchable {p}')
            finally:
                os.chmod(locked, 0o755)
        # the project root is judged: a docker/slug dir that is a link elsewhere is not the tenant's own
        os.makedirs(os.path.join(t2, 'projects', 'p1', 'docker', 'volumes', 'data'))
        os.makedirs(os.path.join(t2, 'projects', 'p2', 'docker', 'volumes', 'db'))
        os.makedirs(os.path.join(t2, 'projects', 'rr'))
        os.symlink('/var/run', os.path.join(t2, 'projects', 'rr', 'docker'))
        os.symlink(os.path.join(t2, 'projects', 'p2'), os.path.join(t2, 'projects', 'ln'))
        def own(slug: str, src: str) -> dict:
            return {'Name': f'/{slug}-x', 'Config': {'Labels': {'com.docker.compose.project': slug}},
                    'Mounts': [{'Type': 'bind', 'Source': src, 'Destination': '/x'}],
                    'HostConfig': {'NetworkMode': f'{slug}_default'}, 'NetworkSettings': {'Networks': {f'{slug}_default': {}}}}
        pdir = os.path.join(t2, 'projects')
        assert not mounts_docker_sock(own('p1', os.path.join(pdir, 'p1', 'docker', 'volumes', 'data')),
                                      project_dir=os.path.join(pdir, 'p1', 'docker'))
        assert mounts_docker_sock(own('rr', os.path.join(pdir, 'rr', 'docker', 'docker.sock')),
                                  project_dir=os.path.join(pdir, 'rr', 'docker'))
        assert mounts_docker_sock(own('ln', os.path.join(pdir, 'ln', 'docker', 'volumes', 'db')),
                                  project_dir=os.path.join(pdir, 'ln', 'docker'))
        assert mounts_docker_sock(own('p1', os.path.join(pdir, 'p2', 'docker', 'volumes', 'db')),
                                  project_dir=os.path.join(pdir, 'p1', 'docker'))
        assert mounts_docker_sock(own('p1', os.path.join(pdir, 'p1', 'docker', 'volumes', 'data')),
                                  project_dir=os.path.join(pdir, 'gone', 'docker'))  # root cannot be located
        # the kernel's view (mountinfo): the container's mount table decides, whatever the path looks like
        real1 = os.path.join(pdir, 'p1', 'docker')
        host_mi = ('22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'
                   '30 22 0:25 / /run rw - tmpfs tmpfs rw\n')
        host_mi_other = host_mi + f'31 22 8:2 / {pdir}/p1/docker/volumes/other rw - ext4 /dev/sda2 rw\n'
        def cont(dev: str, root: str, dst: str = '/x') -> str:
            return f'100 99 {dev} {root} {dst} rw - ext4 /dev/x rw\n'
        data = os.path.join(real1, 'volumes', 'data')
        info = own('p1', data)
        assert not mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', data), host_mountinfo=host_mi)
        # inspect looks fine, the kernel mounted /run (tmpfs, root /): a host bind mount below the project dir
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('0:25', '/'), host_mountinfo=host_mi)
        # a link retargeted after start: same filesystem, but a path outside the project dir
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', '/etc'), host_mountinfo=host_mi)
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', '/'), host_mountinfo=host_mi)
        # another filesystem with the right-looking root
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:2', data), host_mountinfo=host_mi)
        # the parent of the project dir (a bind of projects/p1 when the project is p1/docker)
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', os.path.join(pdir, 'p1')), host_mountinfo=host_mi)
        # no row for the bind (mount table unreadable or the bind shadowed away): refuse
        assert mounts_docker_sock(info, project_dir=real1, mountinfo='', host_mountinfo=host_mi)
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', data, '/other'), host_mountinfo=host_mi)
        # a later mount at the same point shadows the first: the top one counts
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', data) + cont('0:25', '/'), host_mountinfo=host_mi)
        # a different filesystem mounted below the project dir is refused even when it is "the tenant's":
        # a host mount below the project dir is exactly how a socket gets in (conservative, loud)
        other = os.path.join(real1, 'volumes', 'other')
        assert mounts_docker_sock(own('p1', other), project_dir=real1, mountinfo=cont('8:2', '/'), host_mountinfo=host_mi_other)
        assert mounts_docker_sock(own('p1', other), project_dir=real1, mountinfo=cont('8:1', '/'), host_mountinfo=host_mi_other)
        # a host mount AT the project dir, at projects/<slug> or below moves the reference: refused; a
        # separate disk for DATA_PATH, projects/ or an ancestor of it is a normal deployment: contained
        for at in (real1, os.path.dirname(real1), os.path.join(real1, 'volumes'), data):
            assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('0:25', '/'),
                                      host_mountinfo=host_mi + f'60 22 0:25 / {at} rw - tmpfs tmpfs rw\n'), at
        for at in (pdir, os.path.dirname(pdir)):
            disk = host_mi + f'61 22 8:9 / {at} rw - ext4 /dev/sdz rw\n'
            assert not mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:9', data[len(at.rstrip('/')):] or '/'),
                                          host_mountinfo=disk), at
        # a sibling path that only shares a prefix with the tenant dir is not below it
        assert not mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', data),
                                      host_mountinfo=host_mi + f'62 22 0:25 / {os.path.dirname(real1)}x rw - tmpfs tmpfs rw\n')
        # unreadable host table: cannot be judged, refused
        assert mounts_docker_sock(info, project_dir=real1, mountinfo=cont('8:1', data), host_mountinfo='')
        # octal escapes in mountinfo paths ("a b" = a\040b)
        assert parse_mountinfo('1 2 8:1 /a\\040b /m\\040n rw - ext4 x rw')[0]['root'] == '/a b'
        # every row of the container's mount table is judged (allowlist): rbind children, volume rows,
        # propagation, runtime rows on the wrong filesystem, unexplained rows, sibling paths
        cid = 'ab' * 32
        vol = 'p1_store'
        vpoint = f'/var/lib/docker/volumes/{vol}/_data'
        host2 = ('22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:25 / /run rw - tmpfs tmpfs rw\n')
        base_rows = [
            '1 0 0:253 / / rw - overlay overlay rw',
            '2 1 0:270 / /proc rw,nosuid - proc proc rw',
            '3 1 0:271 / /dev rw,nosuid - tmpfs tmpfs rw',
            '4 3 0:273 / /dev/pts rw - devpts devpts rw',
            '5 1 0:281 / /sys ro,nosuid - sysfs sysfs ro',
            '6 5 0:27 /x /sys/fs/cgroup ro,nosuid - cgroup2 cgroup rw',
            '7 3 0:265 / /dev/mqueue rw - mqueue mqueue rw',
            '8 3 0:282 / /dev/shm rw - tmpfs shm rw',
            '9 1 0:283 / /scratch rw - tmpfs tmpfs rw',
            f'10 1 8:1 {vpoint} /v rw master:1 - ext4 /dev/sda1 rw',
            f'11 1 8:1 {data} /x rw - ext4 /dev/sda1 rw',
            f'12 1 8:1 /var/lib/docker/containers/{cid}/hostname /etc/hostname rw - ext4 /dev/sda1 rw',
            f'13 1 8:1 /var/lib/docker/containers/{cid}/hosts /etc/hosts rw - ext4 /dev/sda1 rw',
            '14 2 0:270 /sys /proc/sys ro - proc proc rw',
            '15 2 0:271 /null /proc/kcore rw - tmpfs tmpfs rw',
            '16 5 0:284 / /sys/firmware ro - tmpfs tmpfs ro',
        ]
        vmounts = [{'Type': 'volume', 'Name': vol, 'Source': vpoint, 'Destination': '/v', 'Propagation': ''},
                   {'Type': 'bind', 'Source': data, 'Destination': '/x', 'Propagation': 'rprivate'}]
        def whole(rows: list[str], prop: str = 'rprivate', vinfo: dict | None = None) -> list[str]:
            inf = {'Id': cid, 'Name': '/p1-x', 'Config': {'Labels': {'com.docker.compose.project': 'p1'}},
                   'Mounts': [dict(vmounts[0]), dict(vmounts[1], Propagation=prop)],
                   'HostConfig': {'NetworkMode': 'p1_default', 'Tmpfs': {'/scratch': ''}},
                   'NetworkSettings': {'Networks': {'p1_default': {}}}}
            return mounts_docker_sock(inf, project_dir=real1, volume_info=vinfo or {vol: {'Driver': 'local', 'Mountpoint': vpoint}},
                                      mountinfo='\n'.join(rows) + '\n', host_mountinfo=host2)
        assert not whole(base_rows), whole(base_rows)
        assert whole(base_rows + ['20 11 0:25 / /x/sub rw - tmpfs tmpfs rw'])            # rbind child below a bind
        assert whole(base_rows + ['21 10 0:25 / /v/sub rw master:5 - tmpfs tmpfs rw'])   # host mount below a volume
        assert whole(base_rows + ['22 1 0:25 / /mnt/run rw - tmpfs tmpfs rw'])           # unexplained row
        assert whole(base_rows + ['23 1 0:25 / /xy rw - tmpfs tmpfs rw'])                # sibling of /x: unexplained, not a child
        assert whole(base_rows, prop='rslave') and whole(base_rows, prop='rshared')
        assert whole([r.replace(f' {data} /x rw - ', f' {data} /x rw shared:3 - ') for r in base_rows])
        assert whole([r.replace(f'10 1 8:1 {vpoint}', '10 1 0:25 /') for r in base_rows])   # volume row is another fs
        assert whole([r.replace(vpoint, '/var/lib/docker/volumes/victim_store/_data') for r in base_rows])
        assert whole([r.replace('0:271 /null /proc/kcore', '0:25 / /proc/kcore') for r in base_rows])  # masked file, wrong source
        assert whole([r.replace('0:270 / /proc rw,nosuid - proc proc', '0:25 / /proc rw,nosuid - tmpfs tmpfs') for r in base_rows])
        assert whole([r.replace(f'/containers/{cid}/hosts', '/containers/other/hosts') for r in base_rows])  # /etc/hosts from elsewhere
        assert whole([r for r in base_rows if '/etc/hostname' not in r] + ['12 1 0:25 / /etc/hostname rw - tmpfs tmpfs rw'])
        assert whole([r.replace('0:283 / /scratch rw - tmpfs', '0:283 / /scratch rw - ext4') for r in base_rows])  # tmpfs dest, other fs
        # `init: true` makes the daemon bind its own docker-init in; only then, and only that file
        init_row = '17 1 8:1 /usr/libexec/docker/docker-init /usr/sbin/docker-init ro - ext4 /dev/sda1 rw'
        def with_init(rows: list[str], on: bool) -> list[str]:
            inf = {'Id': cid, 'Name': '/p1-x', 'Config': {'Labels': {'com.docker.compose.project': 'p1'}},
                   'Mounts': [dict(vmounts[0]), dict(vmounts[1], Propagation='rprivate')],
                   'HostConfig': {'NetworkMode': 'p1_default', 'Tmpfs': {'/scratch': ''}, 'Init': on},
                   'NetworkSettings': {'Networks': {'p1_default': {}}}}
            return mounts_docker_sock(inf, project_dir=real1, volume_info={vol: {'Driver': 'local', 'Mountpoint': vpoint}},
                                      mountinfo='\n'.join(rows) + '\n', host_mountinfo=host2)
        assert not with_init(base_rows + [init_row], True)
        assert with_init(base_rows + [init_row], False)
        assert with_init(base_rows + [init_row.replace('/usr/libexec/docker/docker-init', '/var/run')], True)
    # every attached network must be the tenant's own, not only HostConfig.NetworkMode
    assert mounts_docker_sock(bind('/x', nets=('p1_default', 'p2_default')), project_dir='/x')
    assert mounts_docker_sock({'Name': '/p1-x', 'HostConfig': {'NetworkMode': 'p1_default'},
                               'NetworkSettings': {'Networks': {'p1_default': {}, 'bridge': {}}}})
    assert not [w for w in mounts_docker_sock({'Name': '/p1-x', 'HostConfig': {'NetworkMode': 'p1_default'},
                                               'NetworkSettings': {'Networks': {'p1_default': {}}}}) if 'network' in w]
    # exec classifier: 126/127 = the probe could not run, never "absent"
    assert exec_state(0) == 'present' and exec_state(1) == 'absent'
    assert exec_state(126) == 'cannot-run' and exec_state(127) == 'cannot-run' and exec_state(-1) == 'cannot-run'
    # skipped checks are reported as skips, never as passes
    before = len(results)
    assert record('selftest skip', True, 'x', skip=True) is False
    assert results[before]['status'] == 'skip'
    del results[before:]
    secrets.add('hunter2')
    assert scrub('pw hunter2 here') == 'pw <secret> here'
    print('selftest ok')
    return 0


# --------------------------------------------------------------------------- panel API
class Panel:
    def __init__(self) -> None:
        # Like `curl --resolve`: the preview host name always means loopback.
        real = socket.getaddrinfo

        def resolve(host, *a, **k):
            return real('127.0.0.1' if host == PANEL_HOST else host, *a, **k)

        socket.getaddrinfo = resolve  # type: ignore
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=ctx)
        )
        self.base = f'https://{PANEL_HOST}:{PANEL_PORT}'

    def call(self, method: str, path: str, body=None, form=None, timeout=900):
        data, headers = None, {}
        if body is not None:
            data, headers = json.dumps(body).encode(), {'content-type': 'application/json'}
        if form is not None:
            data, headers = urllib.parse.urlencode(form).encode(), {'content-type': 'application/x-www-form-urlencoded'}
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=timeout) as r:
                raw = r.read()
                code = r.status
        except urllib.error.HTTPError as e:
            raw, code = e.read(), e.code
        try:
            return code, json.loads(raw or b'null')
        except ValueError:
            return code, None

    def login(self, email: str, password: str) -> bool:
        code, reg = self.call('GET', '/api/auth/registration-status')
        if code == 200 and reg and reg.get('registrationOpen'):
            code, _ = self.call('POST', '/api/auth/register', {'email': email, 'password': password, 'name': 'Isolation'})
            if code != 200:
                return False
        _, csrf = self.call('GET', '/api/auth/csrf')
        self.call('POST', '/api/auth/callback/credentials', form={
            'csrfToken': (csrf or {}).get('csrfToken', ''), 'email': email, 'password': password,
            'callbackUrl': self.base + '/dashboard',
        })
        return any(c.name.endswith('session-token') or c.name == 'smbt-session' for c in self.jar)


# --------------------------------------------------------------------------- docker probes
def docker(*args: str, env: dict | None = None, timeout: int = 120) -> tuple[int, str]:
    p = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def probe(network: str, script: str, env: dict[str, str] | None = None, timeout: int = 90) -> tuple[int, str]:
    """Run `sh -c script` in a throwaway container on `network`; secrets go in via `-e NAME` only."""
    envargs: list[str] = []
    for name in (env or {}):
        envargs += ['-e', name]
    return docker('run', '--rm', '--network', network, *envargs, '--entrypoint', 'sh', PROBE_IMAGE, '-c', script,
                  env=env, timeout=timeout)


def running_services(slug: str) -> list[str]:
    """Compose service names of the tenant's RUNNING containers (a container name does not carry it:
    realtime is `realtime-dev.<slug>-realtime`)."""
    rc, out = docker('ps', '--filter', f'label=com.docker.compose.project={slug}', '--format',
                     '{{.Label "com.docker.compose.service"}}')
    return [s for s in out.split() if rc == 0]


def containers_of(slug: str) -> list[str]:
    rc, out = docker('ps', '-a', '--filter', f'label=com.docker.compose.project={slug}', '--format', '{{.Names}}')
    return [n for n in out.split() if rc == 0]


def wait_running(slug: str, tries: int = 90) -> bool:
    for _ in range(tries):
        rc, out = docker('ps', '--filter', f'label=com.docker.compose.project={slug}', '--format', '{{.Names}} {{.Status}}')
        names = [l for l in out.splitlines() if l.strip()]
        if rc == 0 and names and all('(healthy)' in l or 'Up' in l and '(health' not in l for l in names) and any(l.split()[0].endswith('-db') for l in names):
            return True
        time.sleep(5)
    return False


class Tenant:
    def __init__(self, key: str, pid: str, slug: str) -> None:
        self.key, self.id, self.slug = key, pid, slug
        self.net = f'{slug}_default'
        self.db_pw = self.anon = self.service = ''
        self.db_host = f'{slug}-db'
        self.db_port = '5432'


def project_dir_of(t: 'Tenant') -> str | None:
    """The tenant's own `<data>/projects/<slug>/docker` on the host (None when the data dir is unknown)."""
    return os.path.join(DATA_DIR, 'projects', t.slug, 'docker') if DATA_DIR else None


def enable_all_groups(panel: 'Panel', t: 'Tenant') -> bool:
    """Turn on every optional service group the panel offers, as the preview smoke does."""
    code, cat = panel.call('GET', f'/api/projects/{t.id}/services')
    names = [g['name'] for g in ((cat or {}).get('groups') or []) if isinstance(g, dict) and g.get('name')]
    if code != 200 or not names:
        return record(f'tenant {t.key}: list service groups', False, f'HTTP {code}, {len(names)} groups')
    code, body = panel.call('POST', f'/api/projects/{t.id}/services', {'groups': names}, timeout=1500)
    started = (body or {}).get('started') or []
    return record(f'tenant {t.key}: enable every service group ({", ".join(names)})',
                  code == 200 and bool((body or {}).get('success')), f'HTTP {code}, started {len(started)}')


def load_credentials(panel: Panel, t: Tenant) -> bool:
    code, cred = panel.call('GET', f'/api/projects/{t.id}/credentials')
    if code != 200 or not cred:
        return False
    t.anon, t.service = cred['api']['anonKey'] or '', cred['api']['serviceRoleKey'] or ''
    t.db_pw = cred['database']['password'] or ''
    t.db_port = str(cred['database'].get('port') or '5432')
    secrets.update({t.anon, t.service, t.db_pw})
    return all([t.anon, t.service, t.db_pw])


def psql_login(from_net: str, target: Tenant, password: str, user: str = 'postgres') -> tuple[str, str]:
    script = (f'psql "host={target.db_host} port={target.db_port} user={user} dbname=postgres '
              f'connect_timeout=6 sslmode=disable" -Atc "select 1" 2>&1')
    rc, out = probe(from_net, script, {'PGPASSWORD': password})
    return db_login_state(rc, out), out


def rest_status(from_net: str, target: Tenant, key: str, service: str, port: int, path: str) -> int | None:
    script = (f'wget -q -S -T 8 -O /dev/null --header "apikey: $K" --header "Authorization: Bearer $K" '
              f'http://{target.slug}-{service}:{port}{path} 2>&1 | grep -m1 -o "HTTP/[0-9.]* [0-9]*"')
    _, out = probe(from_net, script, {'K': key})
    return http_status(out)


def run_checks(panel: Panel, A: Tenant, B: Tenant) -> None:
    for me, other in ((B, A), (A, B)):
        tag = f'tenant {other.key}\'s credentials against tenant {me.key}'
        # database
        s, _ = psql_login(me.net, me, me.db_pw)
        record(f'control: tenant {me.key} own database password logs in', s == 'ok', s)
        for user in ('postgres', 'supabase_admin', 'authenticator'):
            s, _ = psql_login(me.net, me, other.db_pw, user)
            record(f'{tag}: DB password refused as {user}', s == 'denied', s)
        # tenant me's database is not on the other tenant's network at all
        s, _ = psql_login(other.net, me, me.db_pw)
        record(f'tenant {me.key}\'s database is unreachable from tenant {other.key}\'s network (even with the right password)',
               s in ('unreachable',), s)
        # JWTs
        for kind, mine, theirs in (('anon', me.anon, other.anon), ('service_role', me.service, other.service)):
            own = rest_status(me.net, me, mine, 'rest', 3000, '/')
            record(f'control: tenant {me.key} own {kind} key accepted by PostgREST', own == 200, str(own))
            foreign = rest_status(me.net, me, theirs, 'rest', 3000, '/')
            record(f'{tag}: {kind} JWT refused by PostgREST', foreign in (401, 403), str(foreign))
        own = rest_status(me.net, me, me.service, 'auth', 9999, '/admin/users')
        record(f'control: tenant {me.key} own service_role key accepted by GoTrue admin', own == 200, str(own))
        foreign = rest_status(me.net, me, other.service, 'auth', 9999, '/admin/users')
        record(f'{tag}: service_role JWT refused by GoTrue admin', foreign in (401, 403), str(foreign))
        foreign = rest_status(me.net, me, other.anon, 'auth', 9999, '/admin/users')
        record(f'{tag}: anon JWT refused by GoTrue admin', foreign in (401, 403), str(foreign))

    # containers: no docker.sock, not privileged, no host namespaces. Every optional service group is
    # enabled first (see main), so the edge runtime that runs tenant code, realtime and storage are in
    # this list; a group whose service never started is a failure, not a smaller list.
    for t in (A, B):
        names = containers_of(t.slug)
        record(f'tenant {t.key} has containers to inspect', len(names) >= 3, str(len(names)))
        have = set(running_services(t.slug))
        missing = [s for s in EXPECTED_SERVICES if s not in have]
        record(f'tenant {t.key}: every service of every group is present ({", ".join(EXPECTED_SERVICES)})', not missing,
               'missing: ' + ', '.join(missing) if missing else f'{len(have)} services')
        for n in names:
            rc, out = docker('inspect', n)
            try:
                info = json.loads(out)[0]
            except (ValueError, IndexError):
                record(f'inspect {n}', False, 'no inspect output')
                continue
            vols = {}
            for m in info.get('Mounts') or []:
                if m.get('Type') == 'volume' and m.get('Name'):
                    vrc, vout = docker('volume', 'inspect', m['Name'])
                    try:
                        vols[m['Name']] = json.loads(vout)[0]
                    except (ValueError, IndexError):
                        vols[m['Name']] = {'Driver': 'unknown', 'Options': {'unreadable': 'volume inspect failed'}}
            # The kernel's view of each bind: the container's own mount table (readable without root).
            # A container that is not running has no mount table and nothing inside it; every other
            # failure to read it is a finding, never a pass.
            pid = int(((info.get('State') or {}).get('Pid')) or 0)
            mi: str | None = None
            if pid > 0:
                try:
                    with open(f'/proc/{pid}/mountinfo', encoding='utf-8', errors='replace') as fh:
                        mi = fh.read()
                except OSError:
                    mi = ''
            bad = mounts_docker_sock(info, project_dir=project_dir_of(t), volume_info=vols, mountinfo=mi)
            record(f'{n}: no runtime socket, host mount, host namespace, risky capability or unconfined profile', not bad, ', '.join(bad))
            # Belt and braces from the inside. `inspect` is authoritative (a socket can only get into a
            # container through a mount); this catches what inspect cannot show. Images without a shell
            # (PostgREST, Studio, distroless) cannot run `test`: that is a SKIP, never an absence.
            for sock in ('/var/run/docker.sock', '/run/docker.sock', '/run/containerd/containerd.sock'):
                rc, _ = docker('exec', n, 'test', '-e', sock)
                state = exec_state(rc)
                record(f'{n}: {sock} does not exist inside', state == 'absent', f'rc={rc} {state}', skip=state == 'cannot-run')

    # Envoy admin: no address on the tenant network answers on an admin port. The network's gateway IP
    # is only one of them; the shared gateway container joins every tenant network as `<slug>-gw` and
    # is the one that runs Envoy, so every container on the network and that alias are probed too.
    for t in (A, B):
        targets, gw_present = network_targets(t)
        if not targets:
            record(f'tenant {t.key}: Envoy admin ports unreachable from the tenant network', False, 'no probe targets found (docker network inspect failed)')
            continue
        script = ('n=0; for h in ' + ' '.join(targets) + '; do n=$((n+1)); for p in ' + ' '.join(ENVOY_ADMIN_PORTS) +
                  '; do nc -w 3 "$h" "$p" </dev/null >/dev/null 2>&1 && echo "OPEN:$h:$p"; done; done; echo "checked:$n"')
        rc, out = probe(t.net, script)
        open_ports = re.findall(r'OPEN:([^\s]+)', out)
        checked = re.search(r'checked:(\d+)', out)
        if rc in (126, 127) or not checked:
            record(f'tenant {t.key}: Envoy admin ports unreachable from the tenant network', False, f'probe did not run (rc={rc})', skip=True)
            continue
        record(f'tenant {t.key}: Envoy admin ports {"/".join(ENVOY_ADMIN_PORTS)} unreachable on {checked.group(1)} addresses of the tenant network',
               not open_ports, ','.join(open_ports) or 'all closed')
        if not gw_present:
            record(f'tenant {t.key}: Envoy admin port on the shared gateway container (`{t.slug}-gw`)', False,
                   'no shared gateway container on this network (preview without smbt-shared-gateway): not checked', skip=True)

    # Gateway hostname: tenant A's API host and keys through the shared gateway do not open tenant B.
    gateway_checks(A, B)


ENVOY_ADMIN_PORTS = ('9901', '19901')
GATEWAY_CONTAINER = 'smbt-shared-gateway'
GATEWAY_PORT_RANGE = range(8100, 8120)   # TENANT_LISTENER_PORT_BASE .. + MAX_TENANTS (src/lib/tenant-gateway.ts)


def network_targets(t: Tenant) -> tuple[list[str], bool]:
    """Addresses to probe on a tenant network: gateway IP, every attached container (IP + name), and `<slug>-gw`."""
    rc, out = docker('network', 'inspect', t.net)
    try:
        net = json.loads(out)[0]
    except (ValueError, IndexError):
        return [], False
    hosts: list[str] = []
    for cfg in (net.get('IPAM') or {}).get('Config') or []:
        if cfg.get('Gateway'):
            hosts.append(cfg['Gateway'])
    gw_present = False
    for c in (net.get('Containers') or {}).values():
        name = c.get('Name') or ''
        gw_present = gw_present or name == GATEWAY_CONTAINER
        if c.get('IPv4Address'):
            hosts.append(c['IPv4Address'].split('/')[0])
        if name:
            hosts.append(name)
    hosts.append(f'{t.slug}-gw')
    return sorted(set(h for h in hosts if re.fullmatch(r'[A-Za-z0-9_.:-]+', h))), gw_present


def gateway_listener_port(t: Tenant, key: str) -> int | None:
    """The shared gateway's listener for tenant `t`, found by scanning from `t`'s own network with its own key."""
    script = (f'for p in {" ".join(str(p) for p in GATEWAY_PORT_RANGE)}; do '
              f'r=$(wget -q -S -T 3 -O /dev/null --header "Host: {t.slug}-gw:$p" --header "apikey: $K" --header "Authorization: Bearer $K" '
              f'http://{t.slug}-gw:$p/rest/v1/ 2>&1 | grep -m1 -o "HTTP/[0-9.]* [0-9]*"); echo "P:$p:$r"; done')
    _, out = probe(t.net, script, {'K': key}, timeout=120)
    for m in re.finditer(r'P:(\d+):(HTTP/[0-9.]+ (\d+))?', out):
        if m.group(3) == '200':
            return int(m.group(1))
    return None


def gateway_status(from_net: str, host_port: str, host_header: str, key: str, path: str = '/rest/v1/') -> int | None:
    script = (f'wget -q -S -T 8 -O /dev/null --header "Host: {host_header}" --header "apikey: $K" --header "Authorization: Bearer $K" '
              f'http://{host_port}{path} 2>&1 | grep -m1 -o "HTTP/[0-9.]* [0-9]*"')
    _, out = probe(from_net, script, {'K': key})
    return http_status(out)


def gateway_checks(A: Tenant, B: Tenant) -> None:
    """Through the shared gateway: A's host + keys against B's listener, and B's listener port from A's network."""
    for t in (A, B):
        _, present = network_targets(t)
        if not present:
            record(f'gateway hostname: tenant {t.key}\'s host and keys do not open the other tenant through the shared gateway', False,
                   f'SKIPPED: no {GATEWAY_CONTAINER} on {t.net}. This preview has no shared gateway; run the data-plane probe on a host with one before calling the gateway covered', skip=True)
            return
    ports = {t.key: gateway_listener_port(t, t.anon) for t in (A, B)}
    for me, other in ((B, A), (A, B)):
        mine, theirs = ports[me.key], ports[other.key]
        if not record(f'control: tenant {me.key} listener found on the shared gateway and answers its own anon key', mine is not None, str(mine)):
            continue
        host = f'{me.slug}-gw:{mine}'
        # other tenant's key on my listener, my own host header
        s = gateway_status(me.net, host, host, other.anon)
        record(f'gateway: tenant {other.key}\'s anon key refused on tenant {me.key}\'s listener', s in (401, 403), str(s))
        # other tenant's key AND host header on my listener
        s = gateway_status(me.net, host, f'{other.slug}-gw:{theirs}', other.anon)
        record(f'gateway: tenant {other.key}\'s host + key do not open tenant {me.key}\'s listener', s is not None and s != 200, str(s))
        # other tenant's listener port through my network alias
        if theirs is not None and theirs != mine:
            s = gateway_status(me.net, f'{me.slug}-gw:{theirs}', f'{other.slug}-gw:{theirs}', other.anon)
            record(f'gateway: tenant {other.key}\'s listener port is not reachable with its key through tenant {me.key}\'s network', s is None or s != 200, str(s))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--report', default=None, help='report path; "auto" = reports/isolation/<date>-dataplane.json')
    ap.add_argument('--keep', action='store_true', help='leave the two tenants behind')
    ap.add_argument('--selftest', action='store_true')
    args = ap.parse_args()
    if args.report == 'auto':
        args.report = time.strftime('reports/isolation/%Y-%m-%d-dataplane.json')
    if args.selftest:
        return selftest()

    data = os.environ.get('SMT_AIL_DATA') or os.path.expanduser('~/.local/share/smt-ail-preview')
    env_file = os.path.join(data, '.env')
    pw = ''
    try:
        with open(env_file) as fh:
            for line in fh:
                if line.startswith('SMOKE_PASSWORD='):
                    pw = line.split('=', 1)[1].strip()
    except OSError:
        pass
    if not pw:
        print(f'SKIP: no preview at {data} (run scripts/ail-preview/preview.sh up first)')
        return 2
    secrets.add(pw)
    global DATA_DIR
    DATA_DIR = os.path.realpath(data)

    panel = Panel()
    email = os.environ.get('SMT_AIL_SMOKE_EMAIL', 'smoke@smt-ail.test')
    created: list[Tenant] = []
    t0 = time.time()
    try:
        if not record('panel sign-in', panel.login(email, pw)):
            return 1
        for key in ('A', 'B'):
            code, body = panel.call('POST', '/api/projects', {'name': f'iso-{key.lower()}-{int(time.time()) % 100000}', 'description': 'isolation data plane'})
            proj = (body or {}).get('project') or {}
            if not record(f'create tenant {key}', code == 200 and bool(proj.get('id')), f'HTTP {code}'):
                return 1
            t = Tenant(key, proj['id'], proj['slug'])
            created.append(t)
            code, _ = panel.call('POST', f'/api/projects/{t.id}/deploy')
            if not record(f'deploy tenant {key}', code == 200, f'HTTP {code}'):
                return 1
            if not record(f'tenant {key} containers healthy', wait_running(t.slug)):
                return 1
            if not enable_all_groups(panel, t):
                return 1
            if not record(f'tenant {key} containers healthy with every service group on', wait_running(t.slug)):
                return 1
            if not record(f'tenant {key} credentials readable by the platform admin', load_credentials(panel, t)):
                return 1
        A, B = created
        record('the two tenants have different DB passwords and keys',
               len({A.db_pw, B.db_pw}) == 2 and len({A.anon, B.anon}) == 2 and len({A.service, B.service}) == 2)
        record('the two tenants have different networks and hostnames', A.net != B.net and A.slug != B.slug)
        run_checks(panel, A, B)
    finally:
        if not args.keep:
            for t in created:
                code, _ = panel.call('DELETE', f'/api/projects/{t.id}', timeout=300)
                left = containers_of(t.slug)
                record(f'cleanup: tenant {t.key} deleted, no containers left', code == 200 and not left, f'HTTP {code}, {len(left)} left')

    failed = [r for r in results if r['status'] == 'fail']
    skipped = [r for r in results if r['status'] == 'skip']
    passed = [r for r in results if r['status'] == 'pass']
    summary = {'generated': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'seconds': round(time.time() - t0),
               'total': len(results), 'passed': len(passed), 'failed': len(failed), 'skipped': len(skipped), 'results': results}
    if args.report:
        os.makedirs(os.path.dirname(args.report) or '.', exist_ok=True)
        with open(args.report, 'w') as fh:
            json.dump(summary, fh, indent=2)
        print(f'report: {args.report}')
    print(f"data plane: {len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped (of {len(results)})")
    for r in skipped:
        print(f"  SKIPPED (not covered): {r['name']}: {r['detail']}")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
