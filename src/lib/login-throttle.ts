import { createHmac } from 'node:crypto'
import { isIP } from 'node:net'

/**
 * Brute-force protection for the credentials login.
 *
 * Two counters per attempt, both kept in the control-plane database (table `login_throttles`) so a
 * panel restart does not hand an attacker a fresh budget:
 *
 *  - per email: 5 attempts per 15 minutes, then a 15 minute lock;
 *  - per client IP: 20 attempts per 15 minutes (higher, so an office behind one NAT is not locked
 *    out by a few typos), then the same lock.
 *
 * Decisions worth knowing:
 *  - An attempt is counted BEFORE the password is checked, by one atomic upsert, so 100 parallel
 *    guesses still get 5 password checks (no check-then-use race).
 *  - A lock is set once and never extended by further attempts, so hammering a locked account does
 *    not keep the real owner out forever.
 *  - Unknown addresses are throttled exactly like known ones: a lock reveals nothing about which
 *    accounts exist.
 *  - Only hashes are stored (HMAC of the address / IP), not the addresses.
 *  - A store failure propagates: the login fails closed rather than going unthrottled.
 */

export const LOGIN_LIMITS = {
  email: 5,
  ip: 20,
  /** Second-factor and MFA-management attempts per account (`mfa` kind), same window and lock. */
  mfa: 5,
  windowMs: 15 * 60_000,
  lockMs: 15 * 60_000,
} as const

export type ThrottleKind = 'email' | 'ip' | 'mfa'

export interface ThrottleRow {
  attempts: number
  lockedUntil: Date | null
}

/** Every method is one atomic statement in the database-backed implementation. */
export interface ThrottleStore {
  /** Count one attempt. Starts a fresh window first if the old one is over and no lock is active. */
  hit(key: string, now: Date, windowMs: number): Promise<ThrottleRow>
  /** Lock until `until` unless a lock is already running; returns the lock that is in force. */
  lock(key: string, until: Date, now: Date): Promise<Date>
  /** Give one attempt back (a successful login must not eat the IP budget). */
  refund(key: string): Promise<void>
  remove(key: string): Promise<void>
  /** Delete rows whose window is over and that are not locked. */
  purgeExpired(now: Date, windowMs: number): Promise<void>
}

export interface AttemptResult {
  allowed: boolean
  retryAfterSeconds: number
}

/**
 * The key is an HMAC, not a bare hash: a leaked table cannot be checked against a list of known
 * addresses without the server secret. The secret is optional so tests and fresh installs work.
 */
export function throttleKey(kind: ThrottleKind, identifier: string): string {
  // Same chain as the session secret in src/auth.ts.
  const secret =
    process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET || process.env.SERVICE_PASSWORD_NEXTAUTHSECRET || ''
  return `${kind}:${createHmac('sha256', secret).update(`${kind}\0${identifier}`).digest('hex')}`
}

export async function consumeAttempt(
  store: ThrottleStore,
  kind: ThrottleKind,
  identifier: string,
  now: Date = new Date(),
): Promise<AttemptResult> {
  const key = throttleKey(kind, identifier)
  const limit = LOGIN_LIMITS[kind]
  const row = await store.hit(key, now, LOGIN_LIMITS.windowMs)

  let lockedUntil = row.lockedUntil && row.lockedUntil.getTime() > now.getTime() ? row.lockedUntil : null
  if (!lockedUntil && row.attempts > limit) {
    lockedUntil = await store.lock(key, new Date(now.getTime() + LOGIN_LIMITS.lockMs), now)
  }
  if (!lockedUntil || lockedUntil.getTime() <= now.getTime()) {
    return { allowed: true, retryAfterSeconds: 0 }
  }
  return {
    allowed: false,
    retryAfterSeconds: Math.max(1, Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)),
  }
}

// ---------------------------------------------------------------------------
// Client IP
// ---------------------------------------------------------------------------

function parseIPv6Groups(addr: string): number[] | null {
  let a = addr.split('%')[0].toLowerCase()
  // Embedded IPv4 tail (::ffff:1.2.3.4) becomes two hex groups.
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(a)
  if (v4) {
    const p = v4[1].split('.').map(Number)
    if (p.length !== 4 || p.some((n) => n > 255)) return null
    a = a.slice(0, -v4[1].length) + ((p[0] << 8) | p[1]).toString(16) + ':' + ((p[2] << 8) | p[3]).toString(16)
  }
  const halves = a.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail]
  const nums = groups.map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN))
  return nums.length === 8 && nums.every((n) => !Number.isNaN(n)) ? nums : null
}

/** Canonical bucket for an address: IPv4 as is, IPv4-mapped IPv6 as IPv4, other IPv6 by its /64. */
function bucket(raw: string): string | null {
  const value = raw.trim()
  if (!value || value.length > 64) return null
  const kind = isIP(value.split('%')[0])
  if (kind === 4) return value
  if (kind !== 6) return null
  const g = parseIPv6Groups(value)
  if (!g) return null
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) {
    return `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`
  }
  return `${g.slice(0, 4).map((n) => n.toString(16)).join(':')}::/64`
}

/**
 * The client address as the trusted reverse proxy saw it.
 *
 * Proxies APPEND the address of their peer to X-Forwarded-For, so the entry the client controls is
 * on the left and the trustworthy one is on the right. `hops` is how many trusted proxies sit in
 * front of the panel (LOGIN_TRUSTED_PROXY_HOPS, default 1 = just the gateway). Anything that is not
 * an IP address yields null, and the email limit still applies without an IP.
 *
 * Caveat: this only holds when every request really passes through those proxies. A client that
 * reaches the panel's port directly chooses X-Forwarded-For itself and can dodge the per-IP limit
 * (the per-email limit is unaffected). Set LOGIN_TRUSTED_PROXY_HOPS=0 when no proxy is trusted: the
 * forwarding headers are then ignored entirely and only the per-email limit applies.
 */
export function clientIp(headers: Headers, hops = trustedProxyHops()): string | null {
  if (hops === 0) return null
  const xff = headers.get('x-forwarded-for')
  if (xff !== null) {
    const parts = xff.split(',')
    return bucket(parts[parts.length - hops] ?? '')
  }
  const real = headers.get('x-real-ip')
  return real ? bucket(real) : null
}

function trustedProxyHops(): number {
  const n = Number.parseInt(process.env.LOGIN_TRUSTED_PROXY_HOPS ?? '', 10)
  return Number.isInteger(n) && n >= 0 && n <= 10 ? n : 1
}

// ---------------------------------------------------------------------------
// Prisma-backed store
// ---------------------------------------------------------------------------

/** The slice of PrismaClient the store needs, so tests can pass a real or a fake client. */
export interface RawClient {
  $queryRaw<T = unknown>(query: TemplateStringsArray, ...values: unknown[]): Promise<T>
  $executeRaw(query: TemplateStringsArray, ...values: unknown[]): Promise<number>
}

export function createPrismaThrottleStore(db: RawClient): ThrottleStore {
  return {
    async hit(key, now, windowMs) {
      const windowEnd = new Date(now.getTime() - windowMs)
      const rows = await db.$queryRaw<{ attempts: number; locked_until: Date | null }[]>`
        INSERT INTO login_throttles ("key", attempts, window_start, locked_until)
        VALUES (${key}, 1, ${now}, NULL)
        ON CONFLICT ("key") DO UPDATE SET
          attempts = CASE
            WHEN login_throttles.window_start <= ${windowEnd}
             AND (login_throttles.locked_until IS NULL OR login_throttles.locked_until <= ${now})
            THEN 1 ELSE login_throttles.attempts + 1 END,
          window_start = CASE
            WHEN login_throttles.window_start <= ${windowEnd}
             AND (login_throttles.locked_until IS NULL OR login_throttles.locked_until <= ${now})
            THEN ${now} ELSE login_throttles.window_start END,
          locked_until = CASE
            WHEN login_throttles.window_start <= ${windowEnd}
             AND (login_throttles.locked_until IS NULL OR login_throttles.locked_until <= ${now})
            THEN NULL ELSE login_throttles.locked_until END
        RETURNING attempts, locked_until`
      const row = rows[0]
      if (!row) throw new Error('login throttle: upsert returned no row')
      return { attempts: Number(row.attempts), lockedUntil: row.locked_until }
    },
    async lock(key, until, now) {
      const rows = await db.$queryRaw<{ locked_until: Date }[]>`
        UPDATE login_throttles
        SET locked_until = CASE
          WHEN locked_until IS NULL OR locked_until <= ${now} THEN ${until} ELSE locked_until END
        WHERE "key" = ${key}
        RETURNING locked_until`
      return rows[0]?.locked_until ?? until
    },
    async refund(key) {
      await db.$executeRaw`
        UPDATE login_throttles SET attempts = GREATEST(attempts - 1, 0) WHERE "key" = ${key}`
    },
    async remove(key) {
      await db.$executeRaw`DELETE FROM login_throttles WHERE "key" = ${key}`
    },
    async purgeExpired(now, windowMs) {
      const windowEnd = new Date(now.getTime() - windowMs)
      await db.$executeRaw`
        DELETE FROM login_throttles
        WHERE window_start <= ${windowEnd} AND (locked_until IS NULL OR locked_until <= ${now})`
    },
  }
}
