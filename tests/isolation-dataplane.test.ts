import { spawnSync } from 'node:child_process'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'

/** The data-plane probes need a live preview, but their classifiers and secret scrubbing do not. */
describe('isolation data-plane script', () => {
  it('passes its own selftest (status parsing, login classification, docker.sock/privilege detection, scrubbing)', () => {
    const r = spawnSync('python3', [path.resolve('tests/isolation/dataplane/dataplane.py'), '--selftest'], { encoding: 'utf8' })
    expect(r.status, r.stdout + r.stderr).toBe(0)
    expect(r.stdout).toContain('selftest ok')
  })

  it('skips with a clear message, exit 2, when there is no preview', () => {
    const r = spawnSync('python3', [path.resolve('tests/isolation/dataplane/dataplane.py')], {
      encoding: 'utf8',
      env: { ...process.env, SMT_AIL_DATA: '/nonexistent/smt-preview' },
    })
    expect(r.status).toBe(2)
    expect(r.stdout).toMatch(/SKIP: no preview at \/nonexistent\/smt-preview/)
  })
})
