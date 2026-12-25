// composeEnv() is the one place every compose call passes: it must run the bind-source check after the
// compose-directory probe, only where the guard applies, and a refusal from either stops the call.
import { beforeEach, describe, expect, it, vi } from 'vitest'

const assertDataPath = vi.fn()
const assertComposeBinds = vi.fn()
vi.mock('../src/lib/data-path-guard', async (orig) => ({
  ...(await orig<typeof import('../src/lib/data-path-guard')>()),
  assertDataPath: (...a: unknown[]) => assertDataPath(...a),
}))
vi.mock('../src/lib/compose-binds', () => ({ assertComposeBinds: (...a: unknown[]) => assertComposeBinds(...a) }))

beforeEach(() => {
  assertDataPath.mockReset()
  assertComposeBinds.mockReset().mockResolvedValue(undefined)
})

describe('composeEnv runs the bind-source check', () => {
  it('after the host saw the compose directory: once per call, for that directory, with the env it returns', async () => {
    assertDataPath.mockResolvedValue({ status: 'ok', reason: 'host-sees' })
    const { composeEnv } = await import('../src/lib/compose-env')
    const env = await composeEnv('/srv/smt/projects/a/docker')
    await composeEnv('/srv/smt/projects/a/docker')
    expect(assertComposeBinds).toHaveBeenCalledTimes(2)
    expect(assertComposeBinds.mock.calls[0][0]).toBe('/srv/smt/projects/a/docker')
    expect(assertComposeBinds.mock.calls[0][1]).toBe(env)
  })

  it.each(['not-in-container', 'disabled'])('not when the guard does not apply (%s)', async (reason) => {
    assertDataPath.mockResolvedValue({ status: 'ok', reason })
    const { composeEnv } = await import('../src/lib/compose-env')
    await composeEnv('/srv/smt/projects/a/docker')
    expect(assertComposeBinds).not.toHaveBeenCalled()
  })

  it('a refusal from the bind check stops the call', async () => {
    assertDataPath.mockResolvedValue({ status: 'ok', reason: 'host-sees' })
    const { DataPathError } = await import('../src/lib/data-path-guard')
    assertComposeBinds.mockRejectedValue(new DataPathError('DATA_PATH /srv/smt is not visible: /srv/smt/projects/a/docker/volumes'))
    const { composeEnv } = await import('../src/lib/compose-env')
    await expect(composeEnv('/srv/smt/projects/a/docker')).rejects.toBeInstanceOf(DataPathError)
  })

  it('a refusal for the compose directory itself never reaches the bind check', async () => {
    assertDataPath.mockRejectedValue(new Error('refused'))
    const { composeEnv } = await import('../src/lib/compose-env')
    await expect(composeEnv('/srv/smt/projects/a/docker')).rejects.toThrow('refused')
    expect(assertComposeBinds).not.toHaveBeenCalled()
  })
})
