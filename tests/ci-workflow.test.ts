import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as path from 'node:path'
import { load } from 'js-yaml'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

/**
 * The CI "Validate Build" job is the only thing standing between a pull request and a green
 * check, so these tests run its real `run:` scripts with the tools stubbed out and make one
 * tool fail at a time. If the job still passes, the check is decorative.
 *
 * Steps run the way GitHub runs them on ubuntu: `bash --noprofile --norc -eo pipefail`, one
 * process per step, stopping at the first failing step unless it sets `continue-on-error`.
 */

interface Step {
  name?: string
  run?: string
  uses?: string
  shell?: string
  env?: Record<string, string>
  'continue-on-error'?: boolean | string
}

const workflow = load(readFileSync(path.resolve('.github/workflows/ci.yml'), 'utf8')) as {
  jobs: Record<string, { steps: Step[] }>
}
const validate = workflow.jobs.validate
const runSteps = validate.steps.filter((s) => typeof s.run === 'string')

/** Every tool a check step could plausibly call. Each stub fails when its command line matches FAIL_RE. */
const TOOLS = ['npm', 'npx', 'eslint', 'tsc', 'vitest', 'next', 'prisma', 'node']
const STUB = `#!/bin/bash
cmd="$(basename "$0") $*"
if [[ -n "$FAIL_RE" && "$cmd" =~ $FAIL_RE ]]; then echo "stub: failing: $cmd" >&2; exit 7; fi
exit 0
`

let stubDir: string

beforeAll(() => {
  stubDir = mkdtempSync(path.join(tmpdir(), 'ci-workflow-'))
  for (const tool of TOOLS) {
    const file = path.join(stubDir, tool)
    writeFileSync(file, STUB)
    chmodSync(file, 0o755)
  }
})

afterAll(() => {
  rmSync(stubDir, { recursive: true, force: true })
})

/** Run the validate job's shell steps in order; returns whether the job as a whole failed. */
function runJob(failRe: string): { failed: boolean; log: string } {
  let log = ''
  for (const step of runSteps) {
    expect(step.shell ?? 'bash', `step "${step.name}" must use the default bash shell`).toBe('bash')
    const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', step.run as string], {
      encoding: 'utf8',
      env: { NODE_ENV: 'test', ...step.env, PATH: `${stubDir}:/usr/bin:/bin`, FAIL_RE: failRe },
    })
    log += `[${step.name}] exit ${r.status}\n${r.stderr}`
    if (r.status !== 0 && !step['continue-on-error']) return { failed: true, log }
  }
  return { failed: false, log }
}

describe.skipIf(process.platform === 'win32')('CI validate job', () => {
  it('passes when every tool succeeds (so the failures below are caused by the tool, not the harness)', () => {
    const r = runJob('')
    expect(r.failed, r.log).toBe(false)
  })

  it.each([
    ['lint', '^(npm run lint|npx eslint|eslint)( |$)'],
    ['type check', '^(npm run type-check|npx tsc|tsc)( |$)'],
    ['tests', '^(npm test|npm run test|npx vitest|vitest)( |$)'],
    ['the Prisma client generation', '^(npm run db:generate|npx prisma|prisma)( |$)'],
    ['the build', '^(npm run build|npx next|next)( |$)'],
    ['the tenant isolation suite', '^(npm run test:isolation|npx vitest run -c vitest.isolation.config.ts)( |$)'],
  ])('fails the job when %s fail', (_what, failRe) => {
    const r = runJob(failRe)
    expect(r.failed, r.log).toBe(true)
  })

  it('runs install, Prisma generate, lint, type check, tests and build in that order', () => {
    const at = (re: RegExp) => runSteps.findIndex((s) => re.test(s.run as string))
    const order = [
      at(/^\s*npm ci\b/m),
      at(/\bnpm run db:generate\b/),
      at(/\bnpm run lint\b/),
      at(/\bnpm run type-check\b/),
      at(/\bnpm (run )?test\b/),
      at(/\bnpm run build\b/),
    ]
    expect(order.every((i) => i >= 0), `step indexes ${order}`).toBe(true)
    expect([...order].sort((a, b) => a - b)).toEqual(order)
  })
})
