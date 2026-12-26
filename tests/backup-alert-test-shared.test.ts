import { beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ sends: 0 }))

vi.mock('@/lib/backup-alerts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/lib/backup-alerts')>()),
  parseAlertConfig: () => ({
    webhookUrl: 'https://hooks.example.test/x',
    webhookFormat: 'json',
    emailTo: [],
    repeatMs: 1000,
    problems: [],
  }),
  sendBackupAlerts: vi.fn(async () => {
    h.sends += 1
    return { delivered: true, webhook: 'ok', email: 'off' }
  }),
}))

import { resetAlertTestCooldownForTests, runAlertTest } from '../src/lib/backup-alert-test'

beforeEach(() => {
  h.sends = 0
  resetAlertTestCooldownForTests()
})

describe('alert-test cooldown is per process, not per module copy (review F1 class)', () => {
  it('a second copy of the module (another Next bundle) is inside the same cooldown', async () => {
    expect((await runAlertTest(1_000_000)).kind).toBe('sent')
    vi.resetModules()
    const second = await import('../src/lib/backup-alert-test')
    expect(second.runAlertTest).not.toBe(runAlertTest)
    expect((await second.runAlertTest(1_001_000)).kind).toBe('cooldown')
    expect(h.sends).toBe(1)
  })
})
