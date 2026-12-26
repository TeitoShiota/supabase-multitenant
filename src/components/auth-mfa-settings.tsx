'use client'

import { useEffect, useState } from 'react'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

interface Mfa {
  totpEnrollEnabled: boolean
  totpVerifyEnabled: boolean
  maxEnrolledFactors: number
  phoneEnabled: boolean
}

/**
 * Multi-factor authentication for this project's end users (authenticator-app codes, TOTP).
 *
 * Saving restarts the project's auth service. Phone MFA is shown but cannot be changed here: it
 * needs an SMS provider.
 */
export function AuthMfaSettings({ projectId }: { projectId: string }) {
  const [mfa, setMfa] = useState<Mfa | null>(null)
  const [enroll, setEnroll] = useState(true)
  const [verify, setVerify] = useState(true)
  const [max, setMax] = useState('10')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState('')

  function apply(next: Mfa) {
    setMfa(next)
    setEnroll(next.totpEnrollEnabled)
    setVerify(next.totpVerifyEnabled)
    setMax(String(next.maxEnrolledFactors))
  }

  useEffect(() => {
    let cancelled = false
    async function load() {
      try {
        const response = await fetch(`/api/projects/${projectId}/auth/mfa`)
        if (!response.ok) {
          setError(
            response.status === 403
              ? 'You do not have permission to view this project’s MFA settings.'
              : `Could not load MFA settings (${response.status})`
          )
          return
        }
        const data = await response.json()
        if (!cancelled) apply(data.mfa)
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Could not load MFA settings')
      }
    }
    load()
    return () => {
      cancelled = true
    }
  }, [projectId])

  const maxNumber = Number(max)
  // An operator may run a cap outside 1..10; it is only validated (and sent) when the user changes it.
  const maxChanged = mfa !== null && max !== String(mfa.maxEnrolledFactors)
  const maxValid = !maxChanged || (/^\d{1,2}$/.test(max) && maxNumber >= 1 && maxNumber <= 10)
  const mismatch = enroll && !verify

  async function save() {
    setBusy(true)
    setError('')
    setSaved('')
    try {
      const response = await fetch(`/api/projects/${projectId}/auth/mfa`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          totpEnrollEnabled: enroll,
          totpVerifyEnabled: verify,
          ...(maxChanged ? { maxEnrolledFactors: maxNumber } : {}),
        }),
      })
      const data = await response.json()
      if (!response.ok) {
        setError(data.error ?? `Could not save (${response.status})`)
        return
      }
      apply(data.mfa)
      setSaved('MFA settings saved. The auth service was restarted.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>🔐 Multi-factor authentication</CardTitle>
        <CardDescription>
          Let this project’s users protect their sign-in with an authenticator app (TOTP). Saving restarts
          the project’s auth service.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && (
          <div className="bg-red-500/10 border border-red-500/20 text-red-500 px-3 py-2 rounded text-sm">
            {error}
          </div>
        )}
        {saved && (
          <div className="bg-green-500/10 border border-green-500/20 text-green-500 px-3 py-2 rounded text-sm">
            {saved}
          </div>
        )}
        {mfa && (
          <>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={enroll} onChange={(e) => setEnroll(e.target.checked)} />
              Users can enrol an authenticator app
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} />
              Users can verify a code at sign-in
            </label>
            {mismatch && (
              <p className="text-xs text-red-500">
                Enrolment needs verification: turn verification on, or turn enrolment off.
              </p>
            )}
            <div className="max-w-xs">
              <Label htmlFor="mfa-max">Factors per user (1 to 10)</Label>
              <Input
                id="mfa-max"
                inputMode="numeric"
                value={max}
                onChange={(e) => setMax(e.target.value)}
              />
              {!maxValid && <p className="text-xs text-red-500 mt-1">Enter a whole number from 1 to 10.</p>}
            </div>
            <p className="text-xs text-muted-foreground">
              Phone (SMS) MFA is {mfa.phoneEnabled ? 'on' : 'off'} and is not managed here.
            </p>
            <Button onClick={save} disabled={busy || !maxValid || mismatch}>
              {busy ? 'Saving…' : 'Save and restart auth'}
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  )
}
