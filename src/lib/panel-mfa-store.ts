import type { PrismaClient } from '@prisma/client'

import type { MfaAccount, MfaStore } from '@/lib/panel-mfa'

/**
 * The database side of panel MFA. Every write that spends or changes a factor is ONE statement
 * with its precondition in the WHERE clause and reports whether it matched a row, so two parallel
 * requests with the same code or the same pending secret cannot both win
 * (docs/adr/0005-panel-totp-mfa.md). Values are bound parameters; nothing is interpolated.
 */
type Db = Pick<PrismaClient, 'user' | '$executeRaw'>

export function createPrismaMfaStore(db: Db): MfaStore {
  return {
    async load(userId) {
      const row = await db.user.findUnique({
        where: { id: userId },
        select: {
          id: true,
          email: true,
          password: true,
          disabled: true,
          totpSecret: true,
          totpEnabledAt: true,
          totpLastStep: true,
          totpRecoveryHashes: true,
        },
      })
      return row as MfaAccount | null
    },

    async savePending(userId, encrypted) {
      const n = await db.$executeRaw`
        UPDATE users SET totp_secret = ${encrypted}
        WHERE id = ${userId} AND totp_enabled_at IS NULL`
      return n === 1
    },

    async activate(userId, pendingEncrypted, step, hashes) {
      const n = await db.$executeRaw`
        UPDATE users
        SET totp_enabled_at = now(), totp_last_step = ${step}, totp_recovery_hashes = ${hashes}::text[]
        WHERE id = ${userId} AND totp_enabled_at IS NULL AND totp_secret = ${pendingEncrypted}`
      return n === 1
    },

    async claimStep(userId, step) {
      const n = await db.$executeRaw`
        UPDATE users SET totp_last_step = ${step}
        WHERE id = ${userId} AND totp_enabled_at IS NOT NULL
          AND (totp_last_step IS NULL OR totp_last_step < ${step})`
      return n === 1
    },

    async consumeRecovery(userId, hash) {
      const n = await db.$executeRaw`
        UPDATE users SET totp_recovery_hashes = array_remove(totp_recovery_hashes, ${hash})
        WHERE id = ${userId} AND totp_enabled_at IS NOT NULL AND ${hash} = ANY(totp_recovery_hashes)`
      return n === 1
    },

    async clear(userId) {
      const n = await db.$executeRaw`
        UPDATE users
        SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = NULL, totp_recovery_hashes = '{}'
        WHERE id = ${userId} AND totp_enabled_at IS NOT NULL`
      return n === 1
    },

    async replaceRecovery(userId, hashes) {
      const n = await db.$executeRaw`
        UPDATE users SET totp_recovery_hashes = ${hashes}::text[]
        WHERE id = ${userId} AND totp_enabled_at IS NOT NULL`
      return n === 1
    },
  }
}
