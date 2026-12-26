#!/usr/bin/env python3
"""End-to-end check of panel two-factor sign-in and audit export, through the real HTTP surface.

Drives a running panel the way a browser does (Auth.js CSRF + credentials callback), stdlib only:
sets up TOTP, shows that a password alone no longer signs in, signs in with a code, refuses a
replayed code, uses and burns a recovery code, exports an organization's audit log, turns MFA off.

The password is read from an environment variable, never from argv:

    E2E_PANEL_PASSWORD=... scripts/e2e-panel-mfa.py --panel https://panel.example --email you@example.com

The account must exist, must NOT have MFA on, and must be allowed to create an organization.
It leaves MFA off again on success. Exit 0 = every step passed.
"""
import argparse
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def totp(secret: str, at: float, digits: int = 6, period: int = 30) -> str:
    key = base64.b32decode(secret.replace(' ', '').upper() + '=' * (-len(secret.replace(' ', '')) % 8))
    mac = hmac.new(key, struct.pack('>Q', int(at) // period), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    """A cookie jar that sends every cookie back (the panel's session cookie is `Secure`)."""

    def __init__(self, panel: str):
        self.panel = panel.rstrip('/')
        self.cookies: dict[str, str] = {}
        ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect())

    def request(self, method, path, body=None, form=None, extra=None):
        data, headers = None, dict(extra or {})
        if body is not None:
            data, headers['Content-Type'] = json.dumps(body).encode(), 'application/json'
        if form is not None:
            data, headers['Content-Type'] = urllib.parse.urlencode(form).encode(), 'application/x-www-form-urlencoded'
        if self.cookies:
            headers['Cookie'] = '; '.join(f'{k}={v}' for k, v in self.cookies.items())
        req = urllib.request.Request(self.panel + path, data=data, method=method, headers=headers)
        try:
            resp = self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            resp = e
        for header in resp.headers.get_all('Set-Cookie') or []:
            name, _, rest = header.partition('=')
            value = rest.split(';', 1)[0]
            if value == '' or 'Max-Age=0' in header or 'expires=Thu, 01 Jan 1970' in header:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        raw = resp.read().decode('utf-8', 'replace')
        return resp.status, resp.headers, raw

    def json(self, method, path, body=None):
        status, _, raw = self.request(method, path, body=body)
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw

    def sign_in(self, email, password, code=None):
        """-> (signed_in, error_code). Mirrors what `signIn('credentials', {redirect:false})` does."""
        _, _, raw = self.request('GET', '/api/auth/csrf')
        csrf = json.loads(raw)['csrfToken']
        form = {'csrfToken': csrf, 'email': email, 'password': password, 'json': 'true'}
        if code is not None:
            form['code'] = code
        # `X-Auth-Return-Redirect` is what the browser's signIn() sends: the answer comes back as
        # JSON {url} instead of a 302, and the url carries the error code the server threw.
        _, headers, raw = self.request('POST', '/api/auth/callback/credentials', form=form,
                                       extra={'X-Auth-Return-Redirect': '1'})
        url = json.loads(raw).get('url', '') if raw.startswith('{') else (headers.get('Location') or '')
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        status, session = self.json('GET', '/api/auth/session')
        signed_in = isinstance(session, dict) and bool(session.get('user'))
        return signed_in, (query.get('code') or query.get('error') or [None])[0]


steps = []


def record(name, ok, detail=''):
    steps.append((name, bool(ok)))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f' — {detail}' if detail else ''))
    return bool(ok)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--panel', required=True)
    ap.add_argument('--email', required=True)
    args = ap.parse_args()
    password = os.environ.get('E2E_PANEL_PASSWORD', '')
    if not password:
        print('Set E2E_PANEL_PASSWORD (the account password) in the environment.', file=sys.stderr)
        return 2

    b = Browser(args.panel)
    ok, err = b.sign_in(args.email, password)
    if not record('signs in with the password (MFA off)', ok, str(err)):
        return 1

    status, st = b.json('GET', '/api/account/mfa')
    if not record('MFA starts off', status == 200 and st.get('enabled') is False, f'HTTP {status}'):
        return 1

    status, body = b.json('POST', '/api/account/mfa', {'action': 'start', 'password': 'definitely-wrong'})
    record('setup refuses a wrong password', status == 400, f'HTTP {status}')
    status, body = b.json('POST', '/api/account/mfa', {'action': 'start', 'password': password})
    if not record('setup returns a key', status == 200 and body.get('secret'), f'HTTP {status}'):
        return 1
    secret = body['secret']

    status, _ = b.json('POST', '/api/account/mfa', {'action': 'confirm', 'code': '000000'})
    record('a wrong code does not turn it on', status == 400, f'HTTP {status}')
    status, body = b.json('POST', '/api/account/mfa', {'action': 'confirm', 'code': totp(secret, time.time())})
    codes = (body.get('recoveryCodes') if isinstance(body, dict) else None) or []
    if not record('the right code turns it on and returns 10 recovery codes',
                  status == 200 and len(codes) == 10, f'HTTP {status}'):
        return 1

    # ---- a new browser: password alone must not be enough
    other = Browser(args.panel)
    ok, err = other.sign_in(args.email, password)
    record('password alone no longer signs in; the page is told to ask for a code',
           (not ok) and err == 'mfa_required', f'signed_in={ok} code={err}')
    ok, err = other.sign_in(args.email, password, code='000000')
    record('a wrong code is refused', (not ok) and err == 'invalid_mfa_code', f'signed_in={ok} code={err}')

    # the step after the one used at setup (the server accepts one step of clock drift)
    fresh = totp(secret, time.time() + 30)
    ok, err = other.sign_in(args.email, password, code=fresh)
    record('a valid code signs in', ok, f'code={err}')
    third = Browser(args.panel)
    ok, err = third.sign_in(args.email, password, code=fresh)
    record('the same code cannot be used twice', (not ok) and err == 'invalid_mfa_code', f'signed_in={ok} code={err}')

    ok, err = third.sign_in(args.email, password, code=codes[0])
    record('a recovery code signs in', ok, f'code={err}')
    fourth = Browser(args.panel)
    ok, err = fourth.sign_in(args.email, password, code=codes[0])
    record('a recovery code works once', (not ok) and err == 'invalid_mfa_code', f'signed_in={ok} code={err}')

    status, st = third.json('GET', '/api/account/mfa')
    record('nine recovery codes are left', st.get('recoveryCodesLeft') == 9, str(st))

    # ---- audit export, against a real organization
    stamp = str(int(time.time()))
    status, org = third.json('POST', '/api/organizations', {'name': f'e2e-mfa-{stamp}'})
    org_id = (org.get('organization') or org).get('id') if isinstance(org, dict) else None
    if record('creates an organization', status in (200, 201) and org_id, f'HTTP {status}'):
        base = f'/api/organizations/{org_id}/audit/export'
        status, headers, raw = third.request('GET', base + '?format=csv')
        rows = list(csv.reader(io.StringIO(raw)))
        record('CSV export downloads', status == 200 and 'attachment' in (headers.get('Content-Disposition') or '')
               and rows[:1] == [['id', 'time', 'action', 'actor', 'target_type', 'target_id', 'metadata']], f'HTTP {status}')
        status, headers, raw = third.request('GET', base + '?format=json&action=audit.')
        try:
            entries = json.loads(raw)['entries']
        except Exception:
            entries = []
        record('the first export is itself in the log', any(e['action'] == 'audit.export' for e in entries),
               f'{len(entries)} entries')
        status, _, _ = third.request('GET', base + '?format=xml')
        record('a bad format is a 400', status == 400, f'HTTP {status}')
        status, _, _ = third.request('GET', base + '?from=2026-12-02&to=2026-12-01')
        record('an upside-down range is a 400', status == 400, f'HTTP {status}')
        status, _, _ = Browser(args.panel).request('GET', base)
        record('no session, no export', status == 401, f'HTTP {status}')
        status, _, raw = third.request('DELETE', f'/api/organizations/{org_id}')
        record('removes the organization', status in (200, 204), f'HTTP {status}')

    # ---- turn it off again with a recovery code (the TOTP window is already used up)
    status, body = third.json('POST', '/api/account/mfa', {'action': 'disable', 'password': password, 'code': 'zzzzz-zzzzz'})
    record('turning off refuses a wrong code', status == 400, f'HTTP {status}')
    status, body = third.json('POST', '/api/account/mfa', {'action': 'disable', 'password': password, 'code': codes[1]})
    record('turning off works with password + a recovery code', status == 200, f'HTTP {status}')
    ok, err = Browser(args.panel).sign_in(args.email, password)
    record('password alone signs in again', ok, f'code={err}')

    failed = [n for n, ok in steps if not ok]
    print(f"\n{len(steps) - len(failed)}/{len(steps)} passed")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
