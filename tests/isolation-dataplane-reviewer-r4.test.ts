import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'

/**
 * Reviewer attack cases, round 4: path identity in the containment classifier.
 *
 * 1. A link the probe CANNOT RESOLVE because it sits below a directory the (non-root) probe user may
 *    not search. Real project dirs have such dirs (`volumes/db/data` is 0700, owned by the postgres
 *    uid). The root daemon follows the link anyway. Measured live (Docker 29, alpine:3):
 *    `<proj>/volumes/locked/run -> /var/run` with `locked` 0000, bind `<proj>/volumes/locked/run:/x`,
 *    `test -S /x/docker.sock` rc=0, classified contained. `os.path.realpath` is non-strict and stops
 *    at EACCES, returning the path as written. Unresolvable must mean refuse, like dangling/looping.
 * 2. The project ROOT is only realpath'd, never judged. If the tenant's `docker` dir (or slug dir)
 *    resolves to `/var/run` or into ANOTHER tenant's project dir, every bind under it passes.
 *    The resolved root must still be this tenant's own dir.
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

function withBind(slug: string, source: string) {
  return {
    Name: `/${slug}-edge-functions`,
    Config: { Labels: { 'com.docker.compose.project': slug, 'com.docker.compose.service': 'functions' } },
    Mounts: [{ Type: 'bind', Source: source, Destination: '/x' }],
    HostConfig: { NetworkMode: `${slug}_default`, Binds: [`${source}:/x`] },
    NetworkSettings: { Networks: { [`${slug}_default`]: {} } },
  }
}

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'smt-r9-'))
const projects = path.join(base, 'projects')
// tenant acme: a link to /var/run below a dir the probe cannot search
const acme = path.join(projects, 'acme', 'docker')
fs.mkdirSync(path.join(acme, 'volumes', 'locked'), { recursive: true })
fs.mkdirSync(path.join(acme, 'volumes', 'data'), { recursive: true })
fs.symlinkSync('/var/run', path.join(acme, 'volumes', 'locked', 'run'))
fs.chmodSync(path.join(acme, 'volumes', 'locked'), 0o000)
// a victim tenant, and tenants whose root resolves into it or into /var/run
const victim = path.join(projects, 'victim', 'docker')
fs.mkdirSync(path.join(victim, 'volumes', 'db', 'data'), { recursive: true })
fs.symlinkSync(path.join(projects, 'victim'), path.join(projects, 'slugln'))
fs.mkdirSync(path.join(projects, 'dockerln'))
fs.symlinkSync(victim, path.join(projects, 'dockerln', 'docker'))
fs.mkdirSync(path.join(projects, 'runroot'))
fs.symlinkSync('/var/run', path.join(projects, 'runroot', 'docker'))
afterAll(() => {
  fs.chmodSync(path.join(acme, 'volumes', 'locked'), 0o755)
  fs.rmSync(base, { recursive: true, force: true })
})

const asRoot = typeof process.getuid === 'function' && process.getuid() === 0

describe('reviewer R9: a path the probe cannot resolve, or a root that is not the tenant\'s, is not contained', () => {
  it('negative control: a plain bind in the tenant\'s own dir stays contained', () => {
    expect(classify(withBind('acme', path.join(acme, 'volumes', 'data')), acme)).toEqual([])
    expect(classify(withBind('victim', path.join(victim, 'volumes', 'db', 'data')), victim)).toEqual([])
  })
  it.skipIf(asRoot)('flags: link to /var/run below a dir the probe cannot search (EACCES) [live: docker.sock inside]', () => {
    expect(classify(withBind('acme', path.join(acme, 'volumes', 'locked', 'run')), acme)).not.toEqual([])
  })
  it.skipIf(asRoot)('flags: the socket file itself through that unsearchable dir', () => {
    expect(classify(withBind('acme', path.join(acme, 'volumes', 'locked', 'run', 'docker.sock')), acme)).not.toEqual([])
  })
  it('flags: the tenant\'s docker dir is a link to /var/run and the bind is the socket under it', () => {
    const root = path.join(projects, 'runroot', 'docker')
    expect(classify(withBind('runroot', path.join(root, 'docker.sock')), root)).not.toEqual([])
  })
  it('flags: the tenant\'s slug dir is a link to another tenant\'s dir (bind = the victim\'s db data)', () => {
    const root = path.join(projects, 'slugln', 'docker')
    expect(classify(withBind('slugln', path.join(root, 'volumes', 'db', 'data')), root)).not.toEqual([])
  })
  it('flags: the tenant\'s docker dir is a link to another tenant\'s docker dir', () => {
    const root = path.join(projects, 'dockerln', 'docker')
    expect(classify(withBind('dockerln', path.join(root, 'volumes', 'db', 'data')), root)).not.toEqual([])
    expect(classify(withBind('dockerln', path.join(victim, 'volumes', 'db', 'data')), root)).not.toEqual([])
  })
})
