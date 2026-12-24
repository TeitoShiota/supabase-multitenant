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
import http.cookiejar
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PANEL_HOST = os.environ.get('SMT_ISOLATION_PANEL_HOST', 'panel.127-0-0-1.sslip.io')
PANEL_PORT = int(os.environ.get('SMT_ISOLATION_PANEL_PORT', '3543'))
PROBE_IMAGE = os.environ.get('SMT_ISOLATION_PROBE_IMAGE', 'postgres:16-alpine')

results: list[dict] = []
secrets: set[str] = set()


def scrub(text: str) -> str:
    for s in sorted(secrets, key=len, reverse=True):
        if s:
            text = text.replace(s, '<secret>')
    return text


def record(name: str, ok: bool, detail: str = '') -> bool:
    results.append({'name': name, 'ok': bool(ok), 'detail': scrub(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}{' (' + scrub(detail)[:160] + ')' if detail else ''}", flush=True)
    return bool(ok)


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


def mounts_docker_sock(inspect: dict) -> list[str]:
    bad = []
    for m in inspect.get('Mounts') or []:
        if 'docker.sock' in (m.get('Source') or '') or 'docker.sock' in (m.get('Destination') or ''):
            bad.append(f"mount {m.get('Source')} -> {m.get('Destination')}")
    host = inspect.get('HostConfig') or {}
    for b in host.get('Binds') or []:
        if 'docker.sock' in b:
            bad.append(f'bind {b}')
    if host.get('Privileged'):
        bad.append('privileged')
    if (host.get('PidMode') or '') == 'host':
        bad.append('pid=host')
    if (host.get('NetworkMode') or '') == 'host':
        bad.append('network=host')
    if (host.get('IpcMode') or '') == 'host':
        bad.append('ipc=host')
    for cap in host.get('CapAdd') or []:
        if cap.upper() in ('SYS_ADMIN', 'ALL', 'SYS_PTRACE'):
            bad.append(f'cap {cap}')
    for d in host.get('Devices') or []:
        bad.append(f"device {d.get('PathOnHost')}")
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

    # containers: no docker.sock, not privileged, no host namespaces
    for t in (A, B):
        names = containers_of(t.slug)
        record(f'tenant {t.key} has containers to inspect', len(names) >= 3, str(len(names)))
        for n in names:
            rc, out = docker('inspect', n)
            try:
                info = json.loads(out)[0]
            except (ValueError, IndexError):
                record(f'inspect {n}', False, 'no inspect output')
                continue
            bad = mounts_docker_sock(info)
            record(f'{n}: no docker.sock, not privileged, no host pid/net/ipc', not bad, ', '.join(bad))
            rc, _ = docker('exec', n, 'test', '-e', '/var/run/docker.sock')
            record(f'{n}: /var/run/docker.sock does not exist inside', rc != 0, f'rc={rc}')

    # Envoy admin: nothing answers on the network gateway's admin ports from a tenant container
    for t in (A, B):
        script = ('gw=$(ip route | awk \'/default/ {print $3; exit}\'); [ -n "$gw" ] || { echo nogw; exit 3; }; '
                  'for p in 9901 19901; do nc -w 3 "$gw" "$p" </dev/null >/dev/null 2>&1 && echo "OPEN:$p"; done; echo checked:$gw')
        rc, out = probe(t.net, script)
        open_ports = re.findall(r'OPEN:(\d+)', out)
        record(f'tenant {t.key}: Envoy admin ports 9901/19901 unreachable on the network gateway',
               'checked:' in out and not open_ports, ','.join(open_ports) or 'closed')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--report', default=None)
    ap.add_argument('--keep', action='store_true', help='leave the two tenants behind')
    ap.add_argument('--selftest', action='store_true')
    args = ap.parse_args()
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

    failed = [r for r in results if not r['ok']]
    summary = {'generated': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'seconds': round(time.time() - t0),
               'total': len(results), 'failed': len(failed), 'results': results}
    if args.report:
        os.makedirs(os.path.dirname(args.report) or '.', exist_ok=True)
        with open(args.report, 'w') as fh:
            json.dump(summary, fh, indent=2)
        print(f'report: {args.report}')
    print(f"data plane: {len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
