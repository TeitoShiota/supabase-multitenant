import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * Reviewer attack cases, round 3: the allowlist classifier decides from what inspect SAYS, not from
 * what the container really gets. Both cases were measured live (Docker 29, alpine:3):
 *
 * 1. A bind source that is a symlink inside the tenant project dir (`<proj>/volumes/run -> /var/run`).
 *    The daemon follows the link, `test -S /x/docker.sock` succeeds inside, and inspect still shows
 *    `Source: <proj>/volumes/run`, which is "under the project dir", so it is classified contained.
 *    The same holds for a symlinked ancestor (`<proj>/volumes -> /var`) and a file source that is a
 *    link to the socket. The probe runs on the Docker host, so it can resolve the source there.
 * 2. A tenant container attached to a second network (`docker network connect <other>_default`).
 *    It reaches the other tenant's containers (ping rc=0), but `HostConfig.NetworkMode` keeps the
 *    first network, so only `NetworkSettings.Networks` shows it. Every attached network must be the
 *    tenant's own.
 */
const script = path.resolve('tests/isolation/dataplane/dataplane.py')

function classify(info: unknown, projectDir: string): string[] {
  const code = [
    'import importlib.util, json, sys',
    `spec = importlib.util.spec_from_file_location('dp', ${JSON.stringify(script)})`,
    'dp = importlib.util.module_from_spec(spec); spec.loader.exec_module(dp)',
    'a = json.loads(sys.stdin.read())',
    "print(json.dumps(dp.mounts_docker_sock(a['info'], project_dir=a['dir'], volume_info={})))",
  ].join('\n')
  const r = spawnSync('python3', ['-I', '-c', code], { input: JSON.stringify({ info, dir: projectDir }), encoding: 'utf8' })
  if (r.status !== 0) throw new Error(r.stderr)
  return JSON.parse(r.stdout)
}

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r8-'))
const proj = path.join(base, 'projects', 'acme', 'docker')
fs.mkdirSync(path.join(proj, 'volumes', 'db', 'data'), { recursive: true })
fs.mkdirSync(path.join(proj, 'linkroot'), { recursive: true })
// links that leave the project dir
fs.symlinkSync('/var/run', path.join(proj, 'volumes', 'run'))
fs.symlinkSync('/var', path.join(proj, 'linkroot', 'v'))
fs.symlinkSync('/var/run/docker.sock', path.join(proj, 'volumes', 'db', 'webhooks.sql'))
fs.symlinkSync('../../../../../../../../../../etc', path.join(proj, 'volumes', 'rel'))
// a link that stays inside the project dir (must stay contained)
fs.symlinkSync(path.join(proj, 'volumes', 'db', 'data'), path.join(proj, 'volumes', 'dblink'))
afterAll(() => fs.rmSync(base, { recursive: true, force: true }))

const labels = { 'com.docker.compose.project': 'acme', 'com.docker.compose.service': 'functions' }
function withBind(source: string) {
  return {
    Name: '/acme-edge-functions',
    Config: { Labels: labels },
    Mounts: [{ Type: 'bind', Source: source, Destination: '/x' }],
    HostConfig: { NetworkMode: 'acme_default', Binds: [`${source}:/x`] },
    NetworkSettings: { Networks: { acme_default: {} } },
  }
}

describe('reviewer R8: the classifier judges the source the daemon resolves, not the path as written', () => {
  it('a plain bind and an in-project symlink stay contained (negative controls)', () => {
    expect(classify(withBind(path.join(proj, 'volumes', 'db', 'data')), proj)).toEqual([])
    expect(classify(withBind(path.join(proj, 'volumes', 'dblink')), proj)).toEqual([])
  })
  it('flags: bind source is a symlink to /var/run inside the project dir [live: docker.sock inside]', () => {
    expect(classify(withBind(path.join(proj, 'volumes', 'run')), proj)).not.toEqual([])
  })
  it('flags: bind source below a symlinked ancestor (<proj>/linkroot/v -> /var)', () => {
    expect(classify(withBind(path.join(proj, 'linkroot', 'v', 'run')), proj)).not.toEqual([])
  })
  it('flags: file bind source that is a link to the runtime socket', () => {
    expect(classify(withBind(path.join(proj, 'volumes', 'db', 'webhooks.sql')), proj)).not.toEqual([])
  })
  it('flags: relative symlink that climbs out to /etc', () => {
    expect(classify(withBind(path.join(proj, 'volumes', 'rel')), proj)).not.toEqual([])
  })
})

describe('reviewer R9: every attached network must be the tenant\'s own', () => {
  const own = withBind(path.join(proj, 'volumes', 'db', 'data'))
  it('one own network is contained (negative control)', () => {
    expect(classify(own, proj)).toEqual([])
  })
  it('flags: a second network of another tenant [live: other tenant reachable, NetworkMode unchanged]', () => {
    expect(classify({ ...own, NetworkSettings: { Networks: { acme_default: {}, victim_default: {} } } }, proj)).not.toEqual([])
  })
  it('flags: a second network that is the default bridge', () => {
    expect(classify({ ...own, NetworkSettings: { Networks: { acme_default: {}, bridge: {} } } }, proj)).not.toEqual([])
  })
  it('flags: a second network that is a shared platform network', () => {
    expect(classify({ ...own, NetworkSettings: { Networks: { acme_default: {}, 'smbt-shared': {} } } }, proj)).not.toEqual([])
  })
})
