'use client'

import { useCallback, useEffect, useState } from 'react'

interface Fn {
  name: string
  updatedAt: string
  sizeBytes: number
  files?: number
}

interface Shared {
  files: number
  sizeBytes: number
  updatedAt: string
}

const STARTER = `Deno.serve(async (req) => {
  const { name } = await req.json().catch(() => ({ name: 'world' }))
  return new Response(JSON.stringify({ message: \`Hello \${name}!\` }), {
    headers: { 'Content-Type': 'application/json' },
  })
})
`

/** Edge functions: list, deploy (create or replace), view source and recent logs, delete (#149). */
export function ProjectFunctions({ projectId, apiUrl }: { projectId: string; apiUrl: string | null }) {
  const [fns, setFns] = useState<Fn[]>([])
  const [shared, setShared] = useState<Shared | null>(null)
  const [maxUpload, setMaxUpload] = useState<number | null>(null)
  const [replaceShared, setReplaceShared] = useState(false)
  const [name, setName] = useState('')
  const [source, setSource] = useState(STARTER)
  const [logs, setLogs] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    const r = await fetch(`/api/projects/${projectId}/functions`)
    const j = await r.json().catch(() => ({}))
    if (!r.ok) return setError(j.error ?? 'Could not list functions')
    setFns(j.functions)
    setShared(j.shared ?? null)
    setMaxUpload(typeof j.maxUploadBytes === 'number' ? j.maxUploadBytes : null)
  }, [projectId])

  useEffect(() => {
    void load()
  }, [load])

  /** Upload a `.tar.gz` made with `tar czf x.tgz -C supabase/functions/<name> .` (ADR-0004). */
  async function uploadArchive(file: File | undefined, query: string, label: string) {
    if (!file) return
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      if (maxUpload !== null && file.size > maxUpload) {
        return setError(`${file.name} is ${file.size} bytes; the upload limit is ${maxUpload} bytes`)
      }
      const r = await fetch(`/api/projects/${projectId}/functions?${query}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/gzip' },
        body: file,
      })
      const j = await r.json().catch(() => ({}))
      if (!r.ok) return setError(j.error ?? 'Upload failed')
      setNotice(`Uploaded ${label}`)
      await load()
    } catch {
      setError('Upload failed: could not reach the panel')
    } finally {
      setBusy(false)
    }
  }

  async function deploy() {
    setBusy(true)
    setError(null)
    setNotice(null)
    const r = await fetch(`/api/projects/${projectId}/functions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, source }),
    })
    const j = await r.json().catch(() => ({}))
    setBusy(false)
    if (!r.ok) return setError(j.error ?? 'Deploy failed')
    setNotice(`Deployed ${j.function.name}`)
    await load()
  }

  async function open(fn: string) {
    setError(null)
    const r = await fetch(`/api/projects/${projectId}/functions/${fn}`)
    const j = await r.json().catch(() => ({}))
    if (!r.ok) return setError(j.error ?? 'Could not load function')
    setName(fn)
    setSource(j.source)
    setLogs(j.logs)
  }

  async function remove(fn: string) {
    if (!window.confirm(`Delete function "${fn}"? It stops answering immediately.`)) return
    const r = await fetch(`/api/projects/${projectId}/functions/${fn}`, { method: 'DELETE' })
    const j = await r.json().catch(() => ({}))
    if (!r.ok) return setError(j.error ?? 'Delete failed')
    if (name === fn) setLogs(null)
    await load()
  }

  return (
    <section className="mt-6 rounded-xl border border-border bg-card">
      <div className="border-b border-border px-5 py-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Edge functions</h2>
        <p className="mt-1 text-xs text-muted-foreground">
          Served at <code>{apiUrl ?? '<api>'}/functions/v1/&lt;name&gt;</code>. Secrets come from this
          project&apos;s function secrets. Enable the functions service first.
        </p>
      </div>
      <div className="space-y-4 px-5 py-4">
        {fns.length === 0 ? (
          <p className="text-sm text-muted-foreground">No functions deployed yet.</p>
        ) : (
          <ul className="divide-y divide-border rounded-md border border-border">
            {fns.map((f) => (
              <li key={f.name} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
                <button className="font-mono text-foreground hover:underline" onClick={() => void open(f.name)}>
                  {f.name}
                </button>
                <span className="text-xs text-muted-foreground">
                  {new Date(f.updatedAt).toLocaleString()} · {f.files && f.files > 1 ? `${f.files} files · ` : ''}
                  {f.sizeBytes} B
                </span>
                <button className="text-xs text-red-400 hover:underline" onClick={() => void remove(f.name)}>
                  Delete
                </button>
              </li>
            ))}
          </ul>
        )}

        <div className="space-y-2 rounded-md border border-border px-3 py-3">
          <h3 className="text-xs font-semibold text-muted-foreground">Upload a function folder or _shared (.tar.gz)</h3>
          <p className="text-xs text-muted-foreground">
            Create the archive from the folder&apos;s content, e.g.{' '}
            <code>tar czf hello.tgz -C supabase/functions/hello .</code> (needs <code>index.ts</code> at its root) and{' '}
            <code>tar czf shared.tgz -C supabase/functions/_shared .</code>. Functions import it as{' '}
            <code>../_shared/x.ts</code>. A function upload replaces that function&apos;s whole folder.
            {maxUpload !== null && <> Limit: {Math.round(maxUpload / 1024 / 1024)} MiB.</>}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input
              className="w-48 rounded-md border border-border bg-background px-3 py-1.5 font-mono text-sm"
              placeholder="function-name"
              aria-label="Function name for the archive"
              value={name}
              onChange={(e) => setName(e.target.value.trim())}
            />
            <label className="cursor-pointer rounded-md border border-border px-3 py-1.5 text-sm hover:bg-muted">
              Upload function archive
              <input
                type="file"
                accept=".tgz,.tar.gz,application/gzip"
                className="hidden"
                disabled={busy || !name}
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  e.target.value = ''
                  void uploadArchive(file, `name=${encodeURIComponent(name)}`, name)
                }}
              />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="cursor-pointer rounded-md border border-border px-3 py-1.5 text-sm hover:bg-muted">
              Upload _shared archive
              <input
                type="file"
                accept=".tgz,.tar.gz,application/gzip"
                className="hidden"
                disabled={busy}
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  e.target.value = ''
                  if (
                    replaceShared &&
                    !window.confirm('Replace _shared? Files that are not in the archive are deleted and functions importing them break.')
                  ) {
                    return
                  }
                  void uploadArchive(file, replaceShared ? 'shared=1&replace=1' : 'shared=1', '_shared')
                }}
              />
            </label>
            <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <input type="checkbox" checked={replaceShared} onChange={(e) => setReplaceShared(e.target.checked)} />
              Replace instead of merge
            </label>
            <span className="text-xs text-muted-foreground">
              {shared ? `_shared: ${shared.files} files · ${shared.sizeBytes} B` : '_shared: none yet'}
            </span>
          </div>
        </div>

        <div className="space-y-2">
          <input
            className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm"
            placeholder="function-name"
            value={name}
            onChange={(e) => setName(e.target.value.trim())}
          />
          <textarea
            className="h-48 w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
            spellCheck={false}
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
          <button
            className="rounded-md bg-brand px-3 py-1.5 text-sm font-medium text-brand-foreground disabled:opacity-50"
            disabled={busy || !name}
            onClick={() => void deploy()}
          >
            {busy ? 'Deploying…' : 'Deploy'}
          </button>
          {notice && <p className="text-xs text-emerald-400">{notice}</p>}
          {error && <p className="text-xs text-red-400">{error}</p>}
        </div>

        {logs && (
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Recent log lines for {name}</h3>
            <pre className="max-h-48 overflow-auto rounded-md border border-border bg-background p-2 text-xs">
              {logs.length ? logs.join('\n') : 'No log lines mention this function yet.'}
            </pre>
          </div>
        )}
      </div>
    </section>
  )
}
