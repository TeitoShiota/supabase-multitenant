'use client'

import { useCallback, useEffect, useState } from 'react'
import { Check, Copy, Loader2 } from 'lucide-react'

const inputClass =
  'w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm text-foreground outline-none focus:border-brand focus:ring-2 focus:ring-brand/25 disabled:opacity-60'
const buttonClass =
  'inline-flex items-center gap-1.5 rounded-md bg-brand px-3 py-1.5 text-sm font-medium text-brand-foreground disabled:opacity-50'
const quietButtonClass =
  'inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-sm text-foreground hover:bg-muted disabled:opacity-50'

interface Status {
  enabled: boolean
  recoveryCodesLeft: number
  canEnrol: boolean
}

type Stage =
  | { kind: 'loading' }
  | { kind: 'failed'; message: string }
  | { kind: 'idle'; status: Status }
  | { kind: 'password' } // asking for the password to begin
  | { kind: 'pairing'; secret: string; uri: string } // key shown, waiting for the first code
  | { kind: 'codes'; codes: string[]; reason: 'enabled' | 'regenerated' } // shown once
  | { kind: 'reauth'; action: 'disable' | 'regenerate' }

async function post(payload: Record<string, unknown>): Promise<{ ok: boolean; body: Record<string, unknown> }> {
  const response = await fetch('/api/account/mfa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
  return { ok: response.ok, body }
}

const errorOf = (body: Record<string, unknown>, fallback: string) =>
  typeof body.error === 'string' ? body.error : fallback

/**
 * Two-factor sign-in for the signed-in user's own account (docs/adr/0005-panel-totp-mfa.md).
 * The setup key and recovery codes live only in component state: they are never put in the URL,
 * local storage or a cookie, and leave the page when it is closed or the section moves on.
 */
export function MfaSection() {
  const [stage, setStage] = useState<Stage>({ kind: 'loading' })
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const response = await fetch('/api/account/mfa', { cache: 'no-store' })
      const body = (await response.json().catch(() => ({}))) as Record<string, unknown>
      if (!response.ok) throw new Error(errorOf(body, 'Could not load two-factor settings'))
      setStage({ kind: 'idle', status: body as unknown as Status })
    } catch (caught) {
      setStage({ kind: 'failed', message: caught instanceof Error ? caught.message : 'Could not load two-factor settings' })
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  function reset() {
    setPassword('')
    setCode('')
    setError('')
    setCopied(false)
  }

  async function run(payload: Record<string, unknown>, onOk: (body: Record<string, unknown>) => void) {
    setBusy(true)
    setError('')
    try {
      const result = await post(payload)
      if (!result.ok) {
        setError(errorOf(result.body, 'That did not work'))
        return
      }
      onOk(result.body)
    } catch {
      setError('Could not reach the panel. Try again.')
    } finally {
      setBusy(false)
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      setError('Copying is not available here. Select the text and copy it by hand.')
    }
  }

  const heading = (
    <>
      <h2 className="text-lg font-medium text-foreground">Two-factor sign-in</h2>
      <p className="mt-1 text-sm text-muted-foreground">
        Ask for a 6-digit code from an authenticator app (such as Aegis, 1Password or Google
        Authenticator) after your password.
      </p>
    </>
  )

  let body: React.ReactNode
  if (stage.kind === 'loading') {
    body = <p className="mt-3 text-sm text-muted-foreground">Loading…</p>
  } else if (stage.kind === 'failed') {
    body = <p className="mt-3 text-sm text-destructive">{stage.message}</p>
  } else if (stage.kind === 'idle' && !stage.status.canEnrol) {
    body = (
      <p className="mt-3 rounded-lg border border-border bg-surface px-5 py-4 text-sm text-muted-foreground">
        This account signs in with Google or GitHub and has no password, so it cannot use a code
        here. Turn on two-factor sign-in with that provider instead.
      </p>
    )
  } else if (stage.kind === 'idle') {
    body = (
      <div className="mt-4 space-y-3 rounded-lg border border-border bg-surface p-5">
        <p className="text-sm text-foreground">
          Status:{' '}
          <span className={stage.status.enabled ? 'text-emerald-500' : 'text-muted-foreground'}>
            {stage.status.enabled ? 'on' : 'off'}
          </span>
          {stage.status.enabled ? ` · ${stage.status.recoveryCodesLeft} of 10 recovery codes left` : ''}
        </p>
        {stage.status.enabled && stage.status.recoveryCodesLeft <= 2 ? (
          <p className="text-sm text-destructive">
            You are nearly out of recovery codes. Make new ones before you lose your device.
          </p>
        ) : null}
        <div className="flex flex-wrap gap-2">
          {stage.status.enabled ? (
            <>
              <button type="button" className={quietButtonClass} onClick={() => { reset(); setStage({ kind: 'reauth', action: 'regenerate' }) }}>
                New recovery codes
              </button>
              <button type="button" className={quietButtonClass} onClick={() => { reset(); setStage({ kind: 'reauth', action: 'disable' }) }}>
                Turn off
              </button>
            </>
          ) : (
            <button type="button" className={buttonClass} onClick={() => { reset(); setStage({ kind: 'password' }) }}>
              Set up
            </button>
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          Already signed-in sessions stay signed in when you turn this on.
        </p>
      </div>
    )
  } else if (stage.kind === 'password') {
    body = (
      <form
        className="mt-4 space-y-3 rounded-lg border border-border bg-surface p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void run({ action: 'start', password }, (b) => {
            setPassword('')
            setStage({ kind: 'pairing', secret: String(b.secret), uri: String(b.uri) })
          })
        }}
      >
        <label htmlFor="mfa-password" className="block text-sm text-foreground">
          Current password
        </label>
        <input id="mfa-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} disabled={busy} className={inputClass} />
        <div className="flex gap-2">
          <button type="submit" disabled={busy || !password} className={buttonClass}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            Continue
          </button>
          <button type="button" className={quietButtonClass} onClick={() => { reset(); void refresh() }}>
            Cancel
          </button>
        </div>
      </form>
    )
  } else if (stage.kind === 'pairing') {
    body = (
      <form
        className="mt-4 space-y-3 rounded-lg border border-border bg-surface p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void run({ action: 'confirm', code }, (b) => {
            setCode('')
            setStage({ kind: 'codes', codes: (b.recoveryCodes as string[]) ?? [], reason: 'enabled' })
          })
        }}
      >
        <p className="text-sm text-foreground">
          1. In your authenticator app choose “enter a setup key” and type this key (spaces do not
          matter):
        </p>
        <div className="flex items-center gap-2">
          <code className="select-all break-all rounded bg-muted px-2 py-1 font-mono text-sm">{stage.secret.replace(/(.{4})/g, '$1 ').trim()}</code>
          <button type="button" aria-label="Copy setup key" className={quietButtonClass} onClick={() => void copy(stage.secret)}>
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
          </button>
        </div>
        <p className="text-xs text-muted-foreground">
          On a phone, <a className="underline underline-offset-4" href={stage.uri}>open it directly in your app</a>. Time-based, 6 digits, 30 seconds.
        </p>
        <label htmlFor="mfa-confirm-code" className="block text-sm text-foreground">
          2. Enter the 6-digit code the app shows
        </label>
        <input id="mfa-confirm-code" inputMode="numeric" autoComplete="one-time-code" maxLength={12} value={code} onChange={(e) => setCode(e.target.value)} disabled={busy} className={inputClass} />
        <div className="flex gap-2">
          <button type="submit" disabled={busy || !code} className={buttonClass}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            Turn on
          </button>
          <button type="button" className={quietButtonClass} onClick={() => { reset(); void refresh() }}>
            Cancel
          </button>
        </div>
      </form>
    )
  } else if (stage.kind === 'codes') {
    body = (
      <div className="mt-4 space-y-3 rounded-lg border border-border bg-surface p-5">
        <p className="text-sm text-foreground">
          {stage.reason === 'enabled' ? 'Two-factor sign-in is on. ' : 'Your old recovery codes no longer work. '}
          Save these recovery codes somewhere safe. Each works once if you lose your device. They
          are shown only now.
        </p>
        <ul className="grid grid-cols-2 gap-1 font-mono text-sm" aria-label="Recovery codes">
          {stage.codes.map((c) => (
            <li key={c} className="select-all rounded bg-muted px-2 py-1">{c}</li>
          ))}
        </ul>
        <div className="flex gap-2">
          <button type="button" className={quietButtonClass} onClick={() => void copy(stage.codes.join('\n'))}>
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            Copy all
          </button>
          <button type="button" className={buttonClass} onClick={() => { reset(); void refresh() }}>
            I have saved them
          </button>
        </div>
      </div>
    )
  } else {
    const action = stage.action
    body = (
      <form
        className="mt-4 space-y-3 rounded-lg border border-border bg-surface p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void run({ action, password, code }, (b) => {
            reset()
            if (action === 'disable') void refresh()
            else setStage({ kind: 'codes', codes: (b.recoveryCodes as string[]) ?? [], reason: 'regenerated' })
          })
        }}
      >
        <p className="text-sm text-foreground">
          {action === 'disable' ? 'Turn off two-factor sign-in' : 'Make new recovery codes'}: enter your
          password and a code from your app (or a recovery code).
        </p>
        <label htmlFor="mfa-re-password" className="block text-sm text-foreground">Current password</label>
        <input id="mfa-re-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} disabled={busy} className={inputClass} />
        <label htmlFor="mfa-re-code" className="block text-sm text-foreground">Code</label>
        <input id="mfa-re-code" autoComplete="one-time-code" maxLength={32} value={code} onChange={(e) => setCode(e.target.value)} disabled={busy} className={inputClass} />
        <div className="flex gap-2">
          <button type="submit" disabled={busy || !password || !code} className={buttonClass}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            {action === 'disable' ? 'Turn off' : 'Make new codes'}
          </button>
          <button type="button" className={quietButtonClass} onClick={() => { reset(); void refresh() }}>
            Cancel
          </button>
        </div>
      </form>
    )
  }

  return (
    <section className="mt-12">
      {heading}
      {body}
      {error ? <p role="alert" className="mt-3 text-sm text-destructive">{error}</p> : null}
    </section>
  )
}
