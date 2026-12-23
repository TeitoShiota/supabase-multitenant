import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

const script = path.resolve('scripts/ail-build-image.sh')

describe('ail-build-image.sh', () => {
  let repo: string
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  const run = (args: string[] = [], env: Record<string, string> = {}) =>
    spawnSync('bash', [script, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, AIL_BUILD_DRY_RUN: '1', ...env },
    })

  beforeEach(() => {
    repo = mkdtempSync(path.join(tmpdir(), 'ail-build-'))
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 't@example.test')
    git('config', 'user.name', 't')
    git('config', 'commit.gpgsign', 'false')
    writeFileSync(path.join(repo, 'a.txt'), '1')
    git('add', '.')
    git('commit', '-q', '-m', 'one')
  })

  afterEach(() => rmSync(repo, { recursive: true, force: true }))

  it('parses as valid bash', () => {
    execFileSync('bash', ['-n', script])
  })

  it('prints ail/supabase-multitenant:<short-sha> for a clean tree', () => {
    const r = run()
    expect(r.status).toBe(0)
    expect(r.stdout.trim()).toBe(`ail/supabase-multitenant:${git('rev-parse', '--short=12', 'HEAD')}`)
  })

  it('tags the requested SHA, not HEAD', () => {
    const first = git('rev-parse', 'HEAD')
    writeFileSync(path.join(repo, 'a.txt'), '2')
    git('commit', '-qam', 'two')
    const r = run([first])
    expect(r.status).toBe(0)
    expect(r.stdout.trim()).toBe(`ail/supabase-multitenant:${first.slice(0, 12)}`)
    expect(first.slice(0, 12)).not.toBe(git('rev-parse', '--short=12', 'HEAD'))
  })

  it('refuses a dirty tracked file', () => {
    writeFileSync(path.join(repo, 'a.txt'), 'changed')
    const r = run()
    expect(r.status).toBe(1)
    expect(r.stdout).toBe('')
    expect(r.stderr).toMatch(/dirty/)
  })

  it('refuses an untracked file', () => {
    writeFileSync(path.join(repo, 'new.txt'), 'x')
    const r = run()
    expect(r.status).toBe(1)
    expect(r.stderr).toMatch(/dirty/)
  })

  it('rejects an unknown ref and an option-looking ref', () => {
    expect(run(['nope']).status).toBe(2)
    expect(run(['--help']).status).toBe(2)
  })

  it('honours AIL_IMAGE_REPO', () => {
    const r = run([], { AIL_IMAGE_REPO: 'example/img' })
    expect(r.stdout.trim()).toMatch(/^example\/img:[0-9a-f]{12}$/)
  })
})
