import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

import { composeEnv } from './compose-env'

const execFileAsync = promisify(execFile)

/**
 * The environment `docker compose` would give one service, as compose itself resolves it: every
 * file it loads (overrides, `COMPOSE_FILE`), `.env` parsing and interpolation included.
 *
 * Returns null when it cannot be told (docker missing, the file does not render, timeout, or
 * `SMT_VERIFY_COMPOSE_CONFIG=0`), so callers treat it as an extra check and never as a requirement.
 */
export async function effectiveServiceEnv(
  projectDir: string,
  service: string,
  timeoutMs = 20000
): Promise<Record<string, string> | null> {
  if (process.env.SMT_VERIFY_COMPOSE_CONFIG === '0') return null
  try {
    const { stdout } = await execFileAsync('docker', ['compose', 'config', '--format', 'json', service], {
      cwd: projectDir,
      env: await composeEnv(projectDir),
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
    })
    const env = (JSON.parse(stdout) as { services?: Record<string, { environment?: unknown }> }).services?.[service]
      ?.environment
    if (env === undefined) return {}
    if (typeof env !== 'object' || env === null || Array.isArray(env)) return null
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(env as Record<string, unknown>)) {
      if (v !== null && v !== undefined) out[k] = String(v)
    }
    return out
  } catch {
    return null
  }
}
