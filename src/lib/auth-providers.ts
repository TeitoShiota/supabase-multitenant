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

/** The `auth:` service block of a compose file: where it starts, ends and its text. */
function authServiceBlock(
  composeContent: string
): { start: number; end: number; block: string; serviceIndent: string } | null {
  // Only a key directly under `services:` is a service: `depends_on: { auth: ... }` is not.
  const services = composeContent.match(/^services:[ \t]*(?:#.*)?$/m)
  if (!services) return null
  const afterServices = (services.index ?? 0) + services[0].length
  const child = composeContent.slice(afterServices).match(/\n([ \t]+)[^\s#]/)
  if (!child) return null
  const serviceIndent = child[1]

  const serviceMatch = new RegExp(`^${serviceIndent}["']?auth["']?:[ \\t]*(?:#.*)?$`, 'm').exec(composeContent.slice(afterServices))
  if (!serviceMatch) return null
  const start = afterServices + serviceMatch.index + serviceMatch[0].length
  const rest = composeContent.slice(start)
  // The service ends at the next content line at or above the service indent. Blank lines and comments
  // are free-form YAML wherever they sit, so they never end it.
  let end = composeContent.length
  let offset = 0
  for (const line of rest.split('\n')) {
    const content = line.trim()
    if (offset > 0 && content !== '' && !content.startsWith('#') && /^[ \t]*/.exec(line)![0].length <= serviceIndent.length) {
      end = start + offset - 1 // before the newline that precedes this line
      break
    }
    offset += line.length + 1
  }
  return { start, end, block: composeContent.slice(start, end), serviceIndent }
}

/**
 * The `environment:` key of the auth service, at the indent of the service's own keys. An
 * `environment:` nested deeper (inside an `x-*` extension field) is not the container's environment.
 */
function authEnvironmentMatch(block: string): RegExpMatchArray | null {
  const first = /^([ \t]+)[^\s#]/m.exec(block.replace(/^[^\n]*/, ''))
  if (!first) return null
  return block.match(new RegExp(`^(${first[1]})["']?environment["']?:[ \\t]*(?:#.*)?$`, 'm'))
}

/** An active (not commented-out) line that sets `key`, in map (`KEY: v`) or list (`- KEY=v`) form. */
function hasActiveKey(block: string, key: string): boolean {
  return new RegExp(`^[ \\t]*(-[ \\t]+)?["']?${key}(?![A-Z0-9_])`, 'm').test(block)
}

/**
 * The children of the auth service's `environment:` key: where they start and end in the file, their
 * text and the key's indent. Everything else in the service (`labels`, `x-*` fields, `build`) is not
 * what the container gets as environment, so detection, re-pointing and safety checks stop here.
 * Blank and comment lines never end the block.
 */
function authEnvironmentBlock(
  composeContent: string
): { start: number; end: number; text: string; keyIndent: string; serviceIndent: string } | null {
  const found = authServiceBlock(composeContent)
  if (!found) return null
  const match = authEnvironmentMatch(found.block)
  if (!match) return null
  const start = found.start + (match.index ?? 0) + match[0].length
  let end = composeContent.length
  let offset = 0
  const lines = composeContent.slice(start, found.end).split('\n')
  for (const line of lines) {
    const content = line.trim()
    if (offset > 0 && content !== '' && !content.startsWith('#') && /^[ \t]*/.exec(line)![0].length <= match[1].length) {
      end = start + offset - 1
      break
    }
    offset += line.length + 1
  }
  end = Math.min(end, found.end)
  return { start, end, text: composeContent.slice(start, end), keyIndent: match[1], serviceIndent: found.serviceIndent }
}

/**
 * Add the keys that have no active line in the `environment:` block of the `auth` service (a
 * commented-out line counts as missing). Only that block is read and touched: a key of the same name
 * in an `x-*` field or in `labels` is not environment. A map block gets `KEY: value` lines, a list
 * block (`- KEY=value`) gets list items: mixing the two makes the file invalid YAML.
 */
function addMissingAuthEnv(composeContent: string, wanted: Array<[string, string]>): string {
  const env = authEnvironmentBlock(composeContent)
  if (!env) return composeContent // not a GoTrue block we understand; leave it alone

  const missing = wanted.filter(([key]) => !hasActiveKey(env.text, key))
  if (missing.length === 0) return composeContent

  const at = env.start
  // New lines go in like the existing children of `environment:`. An empty block indents one step
  // (the file's own service indent) deeper than the key: a guessed 2 spaces breaks 4-space files.
  const firstChild = composeContent.slice(at).match(/\n([ \t]*)([^\s#][^\n]*)/)
  const hasChildren = firstChild !== null && firstChild[1].length > env.keyIndent.length
  const isList = hasChildren && /^-[ \t]/.test(firstChild[2])
  const keyIndent = hasChildren ? firstChild[1] : `${env.keyIndent}${env.serviceIndent}`
  const inserted = missing
    .map(([key, value]) => (isList ? `\n${keyIndent}- ${key}=${value}` : `\n${keyIndent}${key}: ${value}`))
    .join('')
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

/** GoTrue reads the cap as a float64 (strconv.ParseFloat), so "3.0" runs as 3 and "20" runs as 20. */
function readFactors(value: string | undefined): number {
  if (value === undefined || !/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(value)) return MFA_DEFAULTS.maxEnrolledFactors
  const n = Number(value)
  return Number.isFinite(n) ? n : MFA_DEFAULTS.maxEnrolledFactors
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

/**
 * The `.env` entries for the settings, limited to `only` when given (a partial save writes only what
 * it was sent). Phone MFA is deliberately absent: the compose default is off.
 */
export function mfaEnvEntries(settings: MfaSettings, only?: readonly (keyof MfaSettings)[]): Record<string, string> {
  const all: Record<keyof MfaSettings, [string, string]> = {
    totpEnrollEnabled: [mfaKeys.totpEnroll, String(settings.totpEnrollEnabled)],
    totpVerifyEnabled: [mfaKeys.totpVerify, String(settings.totpVerifyEnabled)],
    maxEnrolledFactors: [mfaKeys.maxFactors, String(settings.maxEnrolledFactors)],
  }
  const names = only ?? (Object.keys(all) as (keyof MfaSettings)[])
  return Object.fromEntries(names.map((n) => all[n]))
}

/**
 * Make the `auth` service of a project's compose pass the MFA variables through under their own
 * `GOTRUE_MFA_*` names, with GoTrue's defaults and phone MFA off. Idempotent.
 *
 * A line for one of the five managed variables inside the auth service that does not already read the
 * panel's variable (`${GOTRUE_MFA_X...}`) is re-pointed at it, whatever its shape: the stock
 * `${MFA_X}` (quoted or not), `${MFA_X:-d}`, or a hard-coded value. What the line said stays as the
 * innermost fallback, `${GOTRUE_MFA_X:-<old>}`, so an operator's setting keeps applying until the
 * panel saves its own. A line that cannot be re-pointed safely is reported by `mfaComposeBlockers`.
 * Other MFA settings (expiry durations, WebAuthn) and other services are left alone.
 */
export function ensureAuthMfaEnv(composeContent: string): string {
  const env = authEnvironmentBlock(composeContent)
  if (!env) return composeContent
  const { block } = repointMfa(env.text)
  const repointed = composeContent.slice(0, env.start) + block + composeContent.slice(env.end)
  return addMissingAuthEnv(
    repointed,
    Object.values(mfaKeys).map((key): [string, string] => [key, mfaComposeValue(key, key.replace(/^GOTRUE_/, ''))])
  )
}

/**
 * A reason the auth service cannot take the MFA variables at all (so a save would be reported and then
 * ignored), or null. Without an `environment:` map or list that the panel can extend (`env_file`
 * only, a flow map, an anchored block) it adds nothing to the container; without an `auth` service
 * it found nothing to configure.
 */
export function mfaComposeStructureProblem(composeContent: string): string | null {
  const found = authServiceBlock(composeContent)
  if (!found) return "has no auth service the panel can find (it must be a plain `auth:` key under `services:`)"
  if (!authEnvironmentMatch(found.block)) {
    return 'has an auth service without a plain `environment:` block (env_file, a flow map or an anchor are not supported)'
  }
  return null
}

/**
 * Resolve compose interpolation the way `docker compose` does, for the forms a value can take here:
 * `${VAR}`, `${VAR:-default}`, `${VAR-default}`, nested defaults and `$$`. Returns null for anything
 * else (`${VAR:?err}`, `${VAR:+x}`, a bare `$VAR`), which callers treat as "cannot tell".
 */
export function resolveComposeValue(value: string, vars: Record<string, string>): string | null {
  let out = ''
  for (let i = 0; i < value.length; i++) {
    if (value.startsWith('$$', i)) {
      out += '$'
      i++
    } else if (value.startsWith('${', i)) {
      let depth = 0
      let close = -1
      for (let j = i; j < value.length; j++) {
        if (value.startsWith('${', j)) {
          depth++
          j++
        } else if (value[j] === '}') {
          depth--
          if (depth === 0) {
            close = j
            break
          }
        }
      }
      if (close < 0) return null
      const inner = value.slice(i + 2, close)
      const m = /^([A-Za-z_][A-Za-z0-9_]*)(?::?-([\s\S]*))?$/.exec(inner)
      if (!m) return null
      const name = m[1]
      const current = vars[name]
      const colon = inner.startsWith(name + ':-')
      const hasDefault = m[2] !== undefined
      if (hasDefault && (current === undefined || (colon && current === ''))) {
        const resolved = resolveComposeValue(m[2], vars)
        if (resolved === null) return null
        out += resolved
      } else {
        out += current ?? ''
      }
      i = close
    } else if (value[i] === '$') {
      return null
    } else {
      out += value[i]
    }
  }
  return out
}

/**
 * The variables a `.env` file defines, read the way compose reads it: an optional `export`, an inline
 * ` # comment` after an unquoted or a quoted value, single quotes literal, double quotes with escapes,
 * and `${VAR}` / `${VAR:-default}` interpolated against `base` and the lines above. CRLF line ends
 * are accepted. This is the one reader for the variables the auth lines and `COMPOSE_FILE` are
 * evaluated against, so the panel and compose cannot disagree about them.
 */
export function parseComposeEnvFile(text: string, base: Record<string, string> = {}): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split(/\r?\n/)) {
    const m = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*(.*)$/.exec(line)
    if (!m) continue
    const rest = m[2]
    const vars = { ...base, ...out }
    let value: string
    if (rest.startsWith("'")) {
      const end = rest.indexOf("'", 1)
      value = end < 0 ? rest.slice(1) : rest.slice(1, end)
    } else if (rest.startsWith('"')) {
      let end = 1
      while (end < rest.length && rest[end] !== '"') end += rest[end] === '\\' ? 2 : 1
      const body = rest.slice(1, end)
      const interpolated = resolveComposeValue(body, vars) ?? body
      value = interpolated.replace(/\\([nrt"\\])/g, (_, c: string) => ({ n: '\n', r: '\r', t: '\t' })[c] ?? c)
    } else {
      const raw = rest.replace(/(^| )#.*$/, '').trim()
      value = resolveComposeValue(raw, vars) ?? raw
    }
    out[m[1]] = value
  }
  return out
}

/** Compose reads CRLF files like LF ones; the line-based readers here must not see the `\r`. */
export function normaliseEol(text: string): string {
  return text.replace(/\r\n/g, '\n')
}

/**
 * The MFA settings auth actually runs with. For each managed variable that has an active line in the
 * auth service's `environment:` block, that line's value is resolved the way compose does, against
 * `vars` (the project's `.env` over the panel's own environment). A variable with no line reads from
 * `vars`, which is what the line `ensureAuthMfaEnv` adds will say. `unresolved` lists the managed
 * keys whose line the panel cannot evaluate; those read as the default and must not be trusted.
 */
export function mfaViewFromCompose(
  composeContent: string | null,
  vars: Record<string, string>
): { view: MfaView; unresolved: string[] } {
  const derived: Record<string, string> = { ...vars }
  const unresolved: string[] = []
  const env = composeContent === null ? null : authEnvironmentBlock(composeContent)
  if (env) {
    const managed = new Set<string>(Object.values(mfaKeys))
    for (const line of env.text.split('\n')) {
      const m = MFA_LINE.exec(line)
      if (!m || line.trimStart().startsWith('#') || !managed.has(m[4])) continue
      const key = m[4]
      if (m[5] === '' && !m[2]) {
        // A value-less `KEY:` hands auth whatever `.env` (or the panel process) has for KEY, or nothing.
        delete derived[key.replace(/^GOTRUE_/, '')]
        if (vars[key] === undefined) delete derived[key]
        continue
      }
      const unquoted = unquote(m[5].replace(/^(["'])(.*)\1(?:[ \t]+#.*)?$/, '$1$2$1'))
      const text = unquoted === null ? null : /^["']/.test(m[5]) ? unquoted : unquoted.replace(/[ \t]+#.*$/, '')
      const resolved = text === null ? null : resolveComposeValue(text, vars)
      delete derived[key.replace(/^GOTRUE_/, '')]
      delete derived[key]
      if (resolved === null) unresolved.push(key)
      else derived[key] = resolved
    }
  }
  return { view: mfaView(derived), unresolved }
}

/** Managed MFA keys whose line in the auth service the panel cannot safely re-point; saving would be ignored. */
export function mfaComposeBlockers(composeContent: string): string[] {
  const env = authEnvironmentBlock(composeContent)
  return env ? repointMfa(env.text).blocked : []
}

const MFA_LINE = /^([ \t]*)(-[ \t]+)?(["']?)([A-Z0-9_]+)(?:\3:|=)[ \t]*(.*?)[ \t]*$/

function unquote(value: string): string | null {
  const m = /^(["'])(.*)\1$/.exec(value)
  if (m) return m[2]
  return /^["']/.test(value) ? null : value
}

/**
 * Whether a value's outermost expression is the panel's variable: `${KEY}` or `${KEY:-fallback}`.
 * `${KEY_OVERRIDE:-5}` and `${OTHER:-${KEY:-true}}` only mention it, and something else wins there.
 */
function readsPanelVariable(value: string, key: string): boolean {
  const head = '${' + key
  if (!value.startsWith(head) || !value.endsWith('}')) return false
  const rest = value.slice(head.length)
  if (rest !== '}' && !rest.startsWith(':-')) return false
  // The first `${` must close at the very end: `${KEY:-a}${OTHER:-b}` is two expressions, rendered side by side.
  let depth = 0
  for (let i = 0; i < value.length; i++) {
    if (value.startsWith('${', i)) {
      depth++
      i++
    } else if (value[i] === '}') {
      depth--
      if (depth === 0) return i === value.length - 1
    }
  }
  return false
}

function lineReadsPanelVariable(line: string, key: string): boolean {
  const m = MFA_LINE.exec(line)
  if (!m) return false
  const value = unquote(m[5].replace(/^(["'])(.*)\1(?:[ \t]+#.*)?$/, '$1$2$1'))
  return value !== null && readsPanelVariable(value, key)
}

function repointMfa(block: string): { block: string; blocked: string[] } {
  const managed = new Set<string>(Object.values(mfaKeys))
  const blocked: string[] = []
  const all = block.split('\n')
  const indentOf = (l: string) => /^[ \t]*/.exec(l)![0].length
  /** YAML folds a plain scalar over deeper lines: `KEY:` then `5` below it is one value on two lines. */
  const continues = (i: number) => {
    for (let j = i + 1; j < all.length; j++) {
      const t = all[j].trim()
      if (t === '' || t.startsWith('#')) continue
      return indentOf(all[j]) > indentOf(all[i])
    }
    return false
  }
  const lines = all.map((line, i) => {
    const m = MFA_LINE.exec(line)
    if (!m || line.trimStart().startsWith('#') || !managed.has(m[4])) return line
    const [, indent, dash = '', , key, rawValue] = m
    if (continues(i)) {
      // A value spread over several lines can't be wrapped on its first line without changing it.
      blocked.push(key)
      return line
    }
    if (lineReadsPanelVariable(line, key)) return line // already reads the panel's variable
    const old = unquote(rawValue.replace(/^(["'])(.*)\1(?:[ \t]+#.*)?$/, '$1$2$1'))
    // A comment, a YAML tag/anchor/block scalar or flow value can't be wrapped without changing meaning.
    if (old === null || /\s#|^[|>&*!\[{]/.test(old) || /^[|>&*!\[{]/.test(rawValue) || /[\s"'`]/.test(old)) {
      blocked.push(key)
      return line
    }
    let inner = old
    const bare = /^\$\{(MFA_[A-Z_]+)\}$/.exec(old)
    if (bare) inner = '${' + bare[1] + ':-' + mfaComposeDefault(key) + '}'
    else if (old === '') inner = mfaComposeDefault(key)
    const value = '${' + key + ':-' + inner + '}'
    return dash ? `${indent}${dash}${key}=${value}` : `${indent}${key}: ${value}`
  })
  // Safety net: a managed key that is active but still does not read the panel's variable (a shape the
  // line parser did not understand) would be saved and ignored, so it is reported, not skipped.
  for (const key of managed) {
    if (blocked.includes(key)) continue
    const active = lines.filter((l) => !l.trimStart().startsWith('#') && hasActiveKey(l, key))
    if (active.length > 0 && !active.some((l) => lineReadsPanelVariable(l, key))) blocked.push(key)
  }
  return { block: lines.join('\n'), blocked }
}

function mfaComposeValue(key: string, legacy: string): string {
  return '${' + key + ':-${' + legacy + ':-' + mfaComposeDefault(key) + '}}'
}

function mfaComposeDefault(key: string): string {
  if (key === mfaKeys.maxFactors) return String(MFA_DEFAULTS.maxEnrolledFactors)
  if (key === mfaKeys.phoneEnroll || key === mfaKeys.phoneVerify) return 'false'
  return 'true'
}
