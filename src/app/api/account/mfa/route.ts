import { NextRequest, NextResponse } from 'next/server'

import { recordAudit } from '@/lib/access'
import { getSessionUser, verifyPassword } from '@/lib/auth'
import { prisma } from '@/lib/db'
import { createPrismaThrottleStore } from '@/lib/login-throttle'
import {
  confirmEnrolment,
  disableMfa,
  mfaStatus,
  regenerateRecoveryCodes,
  startEnrolment,
  type MfaResult,
  type MfaServiceDeps,
} from '@/lib/panel-mfa'
import { createPrismaMfaStore } from '@/lib/panel-mfa-store'
import { authSecretFromEnv, deriveKey } from '@/lib/panel-totp'

/**
 * Manage your own panel two-factor sign-in (docs/adr/0005-panel-totp-mfa.md).
 *
 * The account is always the session's: no id, email or role comes from the request. POST takes an
 * `action` from a closed list, so an unknown value is refused rather than guessed at. Secrets and
 * recovery codes are returned once in the response and never written to the audit log, which
 * records only that the thing happened.
 */
export const dynamic = 'force-dynamic'

const MAX_BODY_BYTES = 4096
const NO_STORE = { 'Cache-Control': 'no-store' }

function deps(): MfaServiceDeps {
  return {
    store: createPrismaMfaStore(prisma),
    throttle: createPrismaThrottleStore(prisma),
    key: deriveKey(authSecretFromEnv()),
    compare: (password, hash) => verifyPassword(password, hash),
  }
}

function reply(result: MfaResult) {
  return NextResponse.json(result.body, { status: result.status, headers: NO_STORE })
}

export async function GET() {
  const user = await getSessionUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401, headers: NO_STORE })
  return reply(await mfaStatus(deps(), user.id))
}

const ACTIONS = ['start', 'confirm', 'disable', 'regenerate'] as const
type Action = (typeof ACTIONS)[number]

const AUDIT: Record<Action, string> = {
  start: 'account.mfa.setup_started',
  confirm: 'account.mfa.enabled',
  disable: 'account.mfa.disabled',
  regenerate: 'account.mfa.recovery_regenerated',
}

export async function POST(request: NextRequest) {
  const user = await getSessionUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401, headers: NO_STORE })

  const declared = Number(request.headers.get('content-length') ?? '0')
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Request too large.' }, { status: 413, headers: NO_STORE })
  }
  const text = await request.text().catch(() => '')
  if (text.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Request too large.' }, { status: 413, headers: NO_STORE })
  }
  let body: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(text || '{}')
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('shape')
    body = parsed as Record<string, unknown>
  } catch {
    return NextResponse.json({ error: 'Send a JSON object.' }, { status: 400, headers: NO_STORE })
  }

  const action = ACTIONS.find((a) => a === body.action)
  if (!action) return NextResponse.json({ error: 'Unknown action.' }, { status: 400, headers: NO_STORE })

  const d = deps()
  let result: MfaResult
  switch (action) {
    case 'start':
      result = await startEnrolment(d, user.id, body.password)
      break
    case 'confirm':
      result = await confirmEnrolment(d, user.id, body.code)
      break
    case 'disable':
      result = await disableMfa(d, user.id, body.password, body.code)
      break
    case 'regenerate':
      result = await regenerateRecoveryCodes(d, user.id, body.password, body.code)
      break
  }

  // `start` only prepares; it changes nothing about how anyone signs in, so only the other three
  // are evidence. Failures and rate limits are not audited here: the throttle is the record.
  if (result.status === 200 && action !== 'start') {
    await recordAudit({
      action: AUDIT[action],
      actorId: user.id,
      actorEmail: user.email,
      targetType: 'user',
      targetId: user.id,
    })
  }
  return reply(result)
}
