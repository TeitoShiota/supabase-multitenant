/**
 * Social sign-in providers for a project's Auth service (GoTrue).
 *
 * GoTrue reads each provider from its environment: `GOTRUE_EXTERNAL_<NAME>_ENABLED`, `_CLIENT_ID`,
 * `_SECRET` and `_REDIRECT_URI`. Self-hosted Studio has no screen that writes them, so the panel owns
 * this: it stores the four values in the project's `.env`, makes sure the project's compose passes
 * them to the `auth` container, and recreates only that container.
 *
 * Everything here is pure so the rules are testable without a platform.
 */

export interface AuthProviderInfo {
  id: string
  label: string
  /** Where the account owner registers the OAuth app. */
  consoleUrl: string
}

/**
 * Providers whose GoTrue configuration is exactly client id + secret. Apple (a signed-JWT secret),
 * Azure (a tenant URL) and the OIDC family need more than that and are deliberately not offered
 * here until the screen can ask for the extra field.
 */
export const AUTH_PROVIDERS: AuthProviderInfo[] = [
  { id: 'google', label: 'Google', consoleUrl: 'https://console.cloud.google.com/apis/credentials' },
  { id: 'github', label: 'GitHub', consoleUrl: 'https://github.com/settings/developers' },
  { id: 'gitlab', label: 'GitLab', consoleUrl: 'https://gitlab.com/-/user_settings/applications' },
  { id: 'discord', label: 'Discord', consoleUrl: 'https://discord.com/developers/applications' },
  { id: 'bitbucket', label: 'Bitbucket', consoleUrl: 'https://bitbucket.org/account/settings/app-passwords/' },
]

export const AUTH_PROVIDER_IDS = AUTH_PROVIDERS.map((p) => p.id)

export function providerKeys(id: string) {
  const name = id.toUpperCase()
  return {
    enabled: `GOTRUE_EXTERNAL_${name}_ENABLED`,
    clientId: `GOTRUE_EXTERNAL_${name}_CLIENT_ID`,
    secret: `GOTRUE_EXTERNAL_${name}_SECRET`,
    redirect: `GOTRUE_EXTERNAL_${name}_REDIRECT_URI`,
  }
}

/** The URL the account owner must register with the provider as the authorised redirect. */
export function callbackUrl(apiExternalUrl: string): string {
  return `${apiExternalUrl.replace(/\/+$/, '')}/auth/v1/callback`
}

export interface ProviderInput {
  provider: string
  enabled: boolean
  clientId?: string
  /** Omitted when the secret already on file should be kept. */
  secret?: string
}

/** Returns an error message, or null when the input can be applied. */
export function validateProviderInput(
  input: ProviderInput,
  state: { hasSecret: boolean; hasClientId: boolean }
): string | null {
  if (!AUTH_PROVIDER_IDS.includes(input.provider)) return `Unknown provider "${input.provider}"`
  if (!input.enabled) return null

  const clientId = input.clientId?.trim() ?? ''
  if (!clientId && !state.hasClientId) return 'A client ID is required to enable a provider'
  if (!input.secret && !state.hasSecret) return 'A client secret is required to enable a provider'
  // These end up in a file read by `docker compose`; a newline would start a new variable.
  if (/[\r\n]/.test(clientId) || /[\r\n]/.test(input.secret ?? '')) {
    return 'Values must be a single line'
  }
  return null
}

/**
 * The `.env` entries for one provider. `null` removes a line (see `mergeEnvFile`).
 *
 * Disabling keeps the client ID and secret: switching a provider off for a moment should not mean
 * pasting the credentials again.
 */
export function providerEnvEntries(
  input: ProviderInput,
  apiExternalUrl: string
): Record<string, string | null> {
  const keys = providerKeys(input.provider)
  const entries: Record<string, string | null> = {
    [keys.enabled]: input.enabled ? 'true' : 'false',
    [keys.redirect]: callbackUrl(apiExternalUrl),
  }
  if (input.clientId !== undefined && input.clientId.trim()) entries[keys.clientId] = input.clientId.trim()
  if (input.secret) entries[keys.secret] = input.secret
  return entries
}

export interface ProviderView {
  id: string
  label: string
  consoleUrl: string
  enabled: boolean
  clientId: string
  /** Whether a secret is on file. The secret itself is never returned. */
  hasSecret: boolean
  callbackUrl: string
}

export function providerViews(env: Record<string, string>, apiExternalUrl: string): ProviderView[] {
  return AUTH_PROVIDERS.map((p) => {
    const keys = providerKeys(p.id)
    return {
      id: p.id,
      label: p.label,
      consoleUrl: p.consoleUrl,
      enabled: env[keys.enabled] === 'true',
      clientId: env[keys.clientId] ?? '',
      hasSecret: Boolean(env[keys.secret]),
      callbackUrl: callbackUrl(apiExternalUrl),
    }
  })
}

/**
 * Make the `auth` service of an existing project's compose pass every provider variable through.
 * Idempotent, and only adds lines that are missing, so a hand-edited value is never overwritten.
 *
 * Projects created before this feature have an `auth` block with the provider lines commented out;
 * without this the values would land in `.env` and never reach the container.
 */
export function ensureAuthProviderEnv(composeContent: string): string {
  const wanted: Array<[string, string]> = []
  for (const p of AUTH_PROVIDERS) {
    const keys = providerKeys(p.id)
    wanted.push(
      [keys.enabled, '${' + keys.enabled + ':-false}'],
      [keys.clientId, '${' + keys.clientId + ':-}'],
      [keys.secret, '${' + keys.secret + ':-}'],
      [keys.redirect, '${' + keys.redirect + ':-}']
    )
  }
  return addMissingAuthEnv(composeContent, wanted)
}

/**
 * Add `KEY: value` lines to the `environment:` block of the `auth` service for keys that have no
 * active line there (a commented-out line counts as missing). Only that block is touched.
 */
/** The `auth:` service block of a compose file: where it starts, ends and its text. */
function authServiceBlock(composeContent: string): { start: number; end: number; block: string } | null {
  const serviceMatch = composeContent.match(/^([ \t]*)auth:[ \t]*$/m)
  if (!serviceMatch) return null

  const serviceIndent = serviceMatch[1]
  const start = (serviceMatch.index ?? 0) + serviceMatch[0].length
  const rest = composeContent.slice(start)
  const endMatch = rest.match(new RegExp(`\\n${serviceIndent}\\S|\\n\\S`))
  const end = endMatch?.index !== undefined ? start + endMatch.index : composeContent.length
  return { start, end, block: composeContent.slice(start, end) }
}

function addMissingAuthEnv(composeContent: string, wanted: Array<[string, string]>): string {
  const found = authServiceBlock(composeContent)
  if (!found) return composeContent
  const { start: blockStart, block } = found

  const environmentMatch = block.match(/^([ \t]*)environment:[ \t]*$/m)
  if (!environmentMatch) return composeContent // not a GoTrue block we understand; leave it alone

  const additions: string[] = []
  for (const [key, value] of wanted) {
    if (!new RegExp(`^[ \\t]*${key}:`, 'm').test(block)) additions.push(`${key}: ${value}`)
  }
  if (additions.length === 0) return composeContent

  const keyIndent = `${environmentMatch[1]}  `
  const inserted = additions.map((line) => `\n${keyIndent}${line}`).join('')
  const at = blockStart + (environmentMatch.index ?? 0) + environmentMatch[0].length
  return `${composeContent.slice(0, at)}${inserted}${composeContent.slice(at)}`
}

/**
 * Multi-factor authentication for a project's Auth service (GoTrue).
 *
 * TOTP is what a typical app uses (enrol a factor, verify a code at login). Phone MFA needs an SMS
 * provider the panel does not configure, so it is shown but never switched on from here: the compose
 * keeps it `false` and nothing in this module writes it.
 */

export const MFA_MAX_FACTORS_LIMIT = 10

/** GoTrue's own defaults, which is what a project that never saved anything runs with. */
export const MFA_DEFAULTS = {
  totpEnrollEnabled: true,
  totpVerifyEnabled: true,
  maxEnrolledFactors: MFA_MAX_FACTORS_LIMIT,
} as const

export const mfaKeys = {
  totpEnroll: 'GOTRUE_MFA_TOTP_ENROLL_ENABLED',
  totpVerify: 'GOTRUE_MFA_TOTP_VERIFY_ENABLED',
  maxFactors: 'GOTRUE_MFA_MAX_ENROLLED_FACTORS',
  phoneEnroll: 'GOTRUE_MFA_PHONE_ENROLL_ENABLED',
  phoneVerify: 'GOTRUE_MFA_PHONE_VERIFY_ENABLED',
} as const

export interface MfaSettings {
  totpEnrollEnabled: boolean
  totpVerifyEnabled: boolean
  maxEnrolledFactors: number
}

export interface MfaView extends MfaSettings {
  /** Read-only: whether phone MFA is on in this project. The panel does not change it. */
  phoneEnabled: boolean
}

/** strconv.ParseBool, which is how GoTrue reads every boolean setting. */
function readBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback
  if (['1', 't', 'T', 'TRUE', 'true', 'True'].includes(value)) return true
  if (['0', 'f', 'F', 'FALSE', 'false', 'False'].includes(value)) return false
  return fallback
}

/** The panel's own variable, else the stock template's `MFA_*` one an operator may have set by hand. */
function mfaRaw(env: Record<string, string>, key: string): string | undefined {
  const own = env[key]
  if (own !== undefined && own !== '') return own
  const legacy = env[key.replace(/^GOTRUE_/, '')]
  return legacy === '' ? undefined : legacy
}

function readFactors(value: string | undefined): number {
  if (value === undefined || !/^\d{1,2}$/.test(value)) return MFA_DEFAULTS.maxEnrolledFactors
  const n = Number(value)
  return n >= 1 && n <= MFA_MAX_FACTORS_LIMIT ? n : MFA_DEFAULTS.maxEnrolledFactors
}

/** The project's MFA settings from its environment; anything missing or malformed reads as the default. */
export function mfaView(env: Record<string, string>): MfaView {
  return {
    totpEnrollEnabled: readBool(mfaRaw(env, mfaKeys.totpEnroll), MFA_DEFAULTS.totpEnrollEnabled),
    totpVerifyEnabled: readBool(mfaRaw(env, mfaKeys.totpVerify), MFA_DEFAULTS.totpVerifyEnabled),
    maxEnrolledFactors: readFactors(mfaRaw(env, mfaKeys.maxFactors)),
    phoneEnabled:
      readBool(mfaRaw(env, mfaKeys.phoneEnroll), false) || readBool(mfaRaw(env, mfaKeys.phoneVerify), false),
  }
}

export type MfaValidation = { ok: true; value: MfaSettings } | { ok: false; error: string }

const MFA_INPUT_KEYS = ['totpEnrollEnabled', 'totpVerifyEnabled', 'maxEnrolledFactors']

/**
 * Check a request body and merge it over the current settings. Unknown keys are refused rather than
 * ignored, so a client that tries to switch phone MFA on (or any other variable) is told no.
 */
export function validateMfaInput(body: unknown, current: MfaSettings): MfaValidation {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    return { ok: false, error: 'Send a JSON object with the MFA settings to change' }
  }
  const input = body as Record<string, unknown>
  const keys = Object.keys(input)
  if (keys.length === 0) return { ok: false, error: 'Nothing to change' }
  const unknown = keys.find((k) => !MFA_INPUT_KEYS.includes(k))
  if (unknown !== undefined) return { ok: false, error: `Unknown setting "${unknown.slice(0, 40)}"` }

  const next: MfaSettings = { ...current }
  for (const key of ['totpEnrollEnabled', 'totpVerifyEnabled'] as const) {
    if (!(key in input)) continue
    if (typeof input[key] !== 'boolean') return { ok: false, error: `${key} must be true or false` }
    next[key] = input[key]
  }
  if ('maxEnrolledFactors' in input) {
    const n = input.maxEnrolledFactors
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > MFA_MAX_FACTORS_LIMIT) {
      return { ok: false, error: `maxEnrolledFactors must be a whole number from 1 to ${MFA_MAX_FACTORS_LIMIT}` }
    }
    next.maxEnrolledFactors = n
  }
  if (next.totpEnrollEnabled && !next.totpVerifyEnabled) {
    return {
      ok: false,
      error: 'TOTP verification cannot be off while enrolment is on: users could add a factor that never confirms',
    }
  }
  return { ok: true, value: next }
}

/** The `.env` entries for the settings. Phone MFA is deliberately absent: the compose default is off. */
export function mfaEnvEntries(settings: MfaSettings): Record<string, string> {
  return {
    [mfaKeys.totpEnroll]: String(settings.totpEnrollEnabled),
    [mfaKeys.totpVerify]: String(settings.totpVerifyEnabled),
    [mfaKeys.maxFactors]: String(settings.maxEnrolledFactors),
  }
}

/**
 * Make the `auth` service of a project's compose pass the MFA variables through under their own
 * `GOTRUE_MFA_*` names, with GoTrue's defaults and phone MFA off. Idempotent; never overwrites a
 * hand-edited line.
 *
 * The one line it does rewrite is the stock template's `GOTRUE_MFA_X: ${MFA_X}` (once uncommented)
 * for the five variables the panel manages, inside the auth service only. That line reads a variable
 * the panel never writes, so the panel's setting would be ignored. The old variable stays as the
 * fallback, `${GOTRUE_MFA_X:-${MFA_X:-default}}`, so a value an operator set there keeps applying until
 * the panel saves its own. Other MFA settings (expiry durations, WebAuthn) are left alone.
 */
export function ensureAuthMfaEnv(composeContent: string): string {
  const found = authServiceBlock(composeContent)
  if (!found) return composeContent
  const managed = Object.values(mfaKeys).join('|')
  const stockLine = new RegExp(`^([ \\t]+)(${managed}):[ \\t]*\\$\\{(MFA_[A-Z_]+)\\}[ \\t]*$`, 'gm')
  const block = found.block.replace(
    stockLine,
    (_m, indent: string, key: string, legacy: string) => `${indent}${key}: ${mfaComposeValue(key, legacy)}`
  )
  const stock = composeContent.slice(0, found.start) + block + composeContent.slice(found.end)
  return addMissingAuthEnv(
    stock,
    Object.values(mfaKeys).map((key): [string, string] => [key, mfaComposeValue(key, key.replace(/^GOTRUE_/, ''))])
  )
}

function mfaComposeValue(key: string, legacy: string): string {
  return '${' + key + ':-${' + legacy + ':-' + mfaComposeDefault(key) + '}}'
}

function mfaComposeDefault(key: string): string {
  if (key === mfaKeys.maxFactors) return String(MFA_DEFAULTS.maxEnrolledFactors)
  if (key === mfaKeys.phoneEnroll || key === mfaKeys.phoneVerify) return 'false'
  return 'true'
}
