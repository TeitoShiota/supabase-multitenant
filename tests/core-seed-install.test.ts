import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { DEFAULT_CORE_REF } from '@/lib/core-seed'

const install = readFileSync('install.sh', 'utf8')

/** The ref/URL validation and the seed_core() function, cut out of install.sh verbatim. */
function installBlocks(): { validate: string; seed: string } {
  const validate = install.match(/case "\$\{SUPABASE_CORE_REF\}" in[\s\S]*?\nesac\ncase "\$\{SUPABASE_CORE_REPO_URL\}" in[\s\S]*?\nesac\n/)
  const seed = install.match(/\nseed_core\(\) \([\s\S]*?\n\)\n/)
  if (!validate || !seed) throw new Error('install.sh: core-seed blocks not found')
  return { validate: validate[0], seed: seed[0] }
}

/** Run install.sh's own validation + seed under POSIX sh against a scratch data dir. */
function runInstallSeed(dataDir: string, env: Record<string, string>) {
  const { validate, seed } = installBlocks()
  const script = [
    'set -e',
    `SUPABASE_MULTITENANT_DATA_DIR='${dataDir}'`,
    'SUPABASE_CORE_REF="${SUPABASE_CORE_REF:-unset}"',
    validate,
    seed,
    'mkdir -p "${SUPABASE_MULTITENANT_DATA_DIR}/core"',
    'if seed_core; then echo SEEDED; else echo NOT-SEEDED; fi',
  ].join('\n')
  return spawnSync('sh', ['-c', script], {
    encoding: 'utf8',
    env: { ...process.env, HOME: dataDir, GIT_CONFIG_NOSYSTEM: '1', SUPABASE_CORE_REF: '', ...env },
  })
}

describe('install.sh core pin', () => {
  it('pins the same core ref as the panel default', () => {
    expect(install).toContain(`SUPABASE_CORE_REF="\${SUPABASE_CORE_REF:-${DEFAULT_CORE_REF}}"`)
  })

  it('hands the ref to the panel', () => {
    expect(install).toContain('- SUPABASE_CORE_REF=${SUPABASE_CORE_REF}')
    expect(install).toContain('SUPABASE_CORE_REF=${SUPABASE_CORE_REF}\n')
  })

  it('parses as valid sh and bash', () => {
    execFileSync('sh', ['-n', 'install.sh'])
    execFileSync('bash', ['-n', 'install.sh'])
  })
})

describe('install.sh core seed (runs the real block under sh)', () => {
  let fixture: string
  let url: string
  let dataDir: string

  beforeAll(() => {
    fixture = mkdtempSync(path.join(tmpdir(), 'install-seed-'))
    const repo = path.join(fixture, 'supabase')
    const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'pipe' })
    execFileSync('git', ['init', '-q', '-b', 'master', repo])
    git('config', 'user.email', 't@example.test')
    git('config', 'user.name', 't')
    git('config', 'commit.gpgsign', 'false')
    git('config', 'uploadpack.allowFilter', 'true')
    mkdirSync(path.join(repo, 'docker'))
    mkdirSync(path.join(repo, 'apps'))
    writeFileSync(path.join(repo, 'docker/docker-compose.yml'), 'name: supabase\n')
    writeFileSync(path.join(repo, 'apps/big.txt'), 'x')
    git('add', '-A')
    git('commit', '-q', '-m', 'template')
    git('tag', 'v1')
    url = `file://${repo}`
  })

  afterAll(() => rmSync(fixture, { recursive: true, force: true }))

  const freshDataDir = () => (dataDir = mkdtempSync(path.join(fixture, 'data-')))

  it('seeds only docker/ at the ref and records it', () => {
    const r = runInstallSeed(freshDataDir(), { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'v1' })
    expect(r.stdout.trim()).toBe('SEEDED')
    const core = path.join(dataDir, 'core')
    expect(readFileSync(path.join(core, 'docker/docker-compose.yml'), 'utf8')).toBe('name: supabase\n')
    expect(readdirSync(core).sort()).toEqual(['.seeded-ref', 'docker'])
    expect(readFileSync(path.join(core, '.seeded-ref'), 'utf8')).toMatch(/^v1 [0-9a-f]{40}\n$/)
  })

  it('never puts the repo URL (it may carry a token) on a git command line', () => {
    // a `git` first on PATH that records its argv, then runs the real one
    const bin = path.join(freshDataDir(), 'bin')
    mkdirSync(bin)
    const realGitPath = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
    const log = path.join(dataDir, 'argv.log')
    writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\nexec '${realGitPath}' "$@"\n`, {
      mode: 0o755,
    })
    const r = runInstallSeed(dataDir, {
      SUPABASE_CORE_REPO_URL: url,
      SUPABASE_CORE_REF: 'v1',
      PATH: `${bin}:${process.env.PATH}`,
    })
    expect(r.stdout.trim()).toBe('SEEDED')
    const argv = readFileSync(log, 'utf8')
    expect(argv).toMatch(/fetch/)
    expect(argv).not.toContain(url)
  })

  it('a failed seed (unknown ref) leaves an empty core/ the panel can seed later', () => {
    const r = runInstallSeed(freshDataDir(), { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'nope' })
    expect(r.stdout.trim()).toBe('NOT-SEEDED')
    expect(readdirSync(path.join(dataDir, 'core'))).toEqual([])
  })

  it('replaces an empty core/docker but never one with content', () => {
    freshDataDir()
    mkdirSync(path.join(dataDir, 'core/docker'), { recursive: true })
    expect(runInstallSeed(dataDir, { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'v1' }).stdout.trim()).toBe('SEEDED')

    freshDataDir()
    mkdirSync(path.join(dataDir, 'core/docker'), { recursive: true })
    writeFileSync(path.join(dataDir, 'core/docker/notes.txt'), 'keep')
    expect(runInstallSeed(dataDir, { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'v1' }).stdout.trim()).toBe('NOT-SEEDED')
    expect(readFileSync(path.join(dataDir, 'core/docker/notes.txt'), 'utf8')).toBe('keep')
  })

  it.each([
    ['ref option', { SUPABASE_CORE_REF: '--upload-pack=touch PWNED' }],
    ['ref with a newline (would add a .env line)', { SUPABASE_CORE_REF: 'v1\nNEXTAUTH_SECRET=x' }],
    ['ref with $ (compose interpolation)', { SUPABASE_CORE_REF: 'v1$HOME' }],
    ['ref range', { SUPABASE_CORE_REF: 'v1..v2' }],
    ['ref refspec', { SUPABASE_CORE_REF: 'v1:refs/heads/x' }],
    ['url option', { SUPABASE_CORE_REPO_URL: '--upload-pack=touch PWNED' }],
    ['url ext:: transport', { SUPABASE_CORE_REPO_URL: 'ext::sh -c touch% PWNED' }],
    ['url helper::', { SUPABASE_CORE_REPO_URL: 'fd::3' }],
    ['url with a newline', { SUPABASE_CORE_REPO_URL: 'https://example.test/x\nAPP_URL=evil' }],
    ['url with $', { SUPABASE_CORE_REPO_URL: 'https://example.test/$HOME' }],
  ])('install.sh refuses a malicious value: %s', (_label, bad) => {
    const r = runInstallSeed(freshDataDir(), { SUPABASE_CORE_REPO_URL: url, SUPABASE_CORE_REF: 'v1', ...bad })
    expect(r.status).toBe(1)
    expect(r.stderr).toMatch(/invalid SUPABASE_CORE_(REF|REPO_URL)|must be an https/)
    expect(r.stdout).not.toContain('SEEDED')
    expect(existsSync(path.join(dataDir, 'core'))).toBe(false)
    expect(existsSync(path.join(process.cwd(), 'PWNED'))).toBe(false)
  })
})
