'use client'

import { useCallback, useEffect, useState } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'

import type { AdvisorReport } from '@/lib/security-advisor'

const LEVEL_STYLE: Record<string, string> = {
  error: 'bg-destructive/15 text-destructive border-destructive/40',
  warn: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  info: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
}

/** What the page says for a failed request. The server never sends Docker or psql text. */
export function advisorErrorMessage(status: number): string {
  if (status === 503) return 'The project database is not reachable. Start the project and check again.'
  if (status === 403) return 'You need the “db:inspect” permission to run the Security Advisor.'
  return 'The Security Advisor is not available.'
}

/**
 * Lint of one project's public schema: tables without row level security and policies that let
 * everyone in. Read-only; the SQL shown under a finding is for a person to review and run.
 */
export function ProjectSecurityAdvisor({ projectId }: { projectId: string }) {
  const [report, setReport] = useState<AdvisorReport | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    setError(null)
    try {
      const r = await fetch(`/api/projects/${encodeURIComponent(projectId)}/security-advisor`, { signal, cache: 'no-store' })
      if (!r.ok) throw new Error(advisorErrorMessage(r.status))
      const j = (await r.json()) as { report: AdvisorReport }
      if (!signal?.aborted) setReport(j.report)
    } catch (e) {
      if (signal?.aborted) return
      setReport(null)
      setError(e instanceof Error ? e.message : 'The Security Advisor is not available.')
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [projectId])

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [load])

  return (
    <section className="mt-6 rounded-xl border border-border bg-card">
      <header className="flex items-center justify-between border-b border-border px-5 py-4">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Security Advisor</h2>
        <button
          onClick={() => void load()}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs hover:bg-accent disabled:opacity-50"
        >
          {loading ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCw className="h-3 w-3" />}
          Check again
        </button>
      </header>
      {error ? (
        <p className="px-5 py-4 text-sm text-red-400" role="alert">{error}</p>
      ) : !report ? (
        <p className="px-5 py-4 text-sm text-muted-foreground">Checking…</p>
      ) : (
        <div className="px-5 py-4">
          <p className="mb-3 text-xs text-muted-foreground">
            {report.summary.tables} public tables checked · {report.summary.error} errors · {report.summary.warn} warnings · {report.summary.info} notes
          </p>
          {report.truncated && (
            <p className="mb-3 text-xs text-amber-300">This schema is very large. Only the first {report.summary.tables} tables were checked.</p>
          )}
          {report.findings.length === 0 ? (
            <p className="text-sm text-foreground">No problems found.</p>
          ) : (
            <ul className="space-y-3">
              {report.findings.map((f, i) => (
                <li key={`${f.rule}:${f.table}:${f.policy ?? ''}:${i}`} className="rounded-lg border border-border px-4 py-3">
                  <div className="mb-1 flex items-center gap-2">
                    <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${LEVEL_STYLE[f.level] ?? ''}`}>{f.level}</span>
                    <span className="font-mono text-xs text-foreground">{f.table}</span>
                  </div>
                  <p className="text-sm text-muted-foreground">{f.message}</p>
                  {f.remediation && (
                    <pre className="mt-2 overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs text-foreground">{f.remediation}</pre>
                  )}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-[11px] text-muted-foreground">Checked {new Date(report.checkedAt).toLocaleString()}</p>
        </div>
      )}
    </section>
  )
}
