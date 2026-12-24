import type { ThrottleRow, ThrottleStore } from '@/lib/login-throttle'

/** In-memory ThrottleStore with the same contract as the Prisma one (see login-throttle-db.test.ts). */
export function createMemoryThrottleStore() {
  const rows = new Map<string, { attempts: number; windowStart: Date; lockedUntil: Date | null }>()
  const windowOver = (r: { windowStart: Date; lockedUntil: Date | null }, now: Date, windowMs: number) =>
    r.windowStart.getTime() <= now.getTime() - windowMs &&
    (!r.lockedUntil || r.lockedUntil.getTime() <= now.getTime())

  const store: ThrottleStore = {
    async hit(key, now, windowMs): Promise<ThrottleRow> {
      let r = rows.get(key)
      if (!r || windowOver(r, now, windowMs)) {
        r = { attempts: 0, windowStart: now, lockedUntil: null }
        rows.set(key, r)
      }
      r.attempts += 1
      return { attempts: r.attempts, lockedUntil: r.lockedUntil }
    },
    async lock(key, until, now) {
      const r = rows.get(key)
      if (!r) return until
      if (!r.lockedUntil || r.lockedUntil.getTime() <= now.getTime()) r.lockedUntil = until
      return r.lockedUntil
    },
    async refund(key) {
      const r = rows.get(key)
      if (r && r.attempts > 0) r.attempts -= 1
    },
    async remove(key) {
      rows.delete(key)
    },
    async purgeExpired(now, windowMs) {
      for (const [key, r] of [...rows]) if (windowOver(r, now, windowMs)) rows.delete(key)
    },
  }
  return { store, rows }
}
