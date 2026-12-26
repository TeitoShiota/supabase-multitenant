'use client'

import { useState } from 'react'
import { Copy, Plug } from 'lucide-react'
import type { ConnectionStrings } from '@/lib/external-db'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'

type Tab = 'next' | 'vite' | 'js' | 'postgres'

/** The "Connect" dialog: what to paste into an app to reach this project. */
export function ProjectConnect({
  apiUrl,
  anonKey,
  database = null,
}: {
  apiUrl: string | null
  anonKey: string | null
  /** The external Postgres endpoint, or null when the operator has not enabled one. */
  database?: ConnectionStrings | null
}) {
  const [open, setOpen] = useState(false)
  const [tab, setTab] = useState<Tab>('next')
  const [copied, setCopied] = useState(false)

  const url = apiUrl ?? '<your API URL>'
  const key = anonKey ?? '<your anon key>'
  const snippets: Record<Tab, string> = {
    next: `# .env.local\nNEXT_PUBLIC_SUPABASE_URL=${url}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${key}`,
    vite: `# .env\nVITE_SUPABASE_URL=${url}\nVITE_SUPABASE_ANON_KEY=${key}`,
    js: `import { createClient } from '@supabase/supabase-js'\n\nexport const supabase = createClient(\n  '${url}',\n  '${key}'\n)`,
    postgres: database
      ? [
          '# Session mode: migrations, psql, supabase db push',
          database.session.url,
          '',
          '# Transaction mode: serverless and short-lived connections',
          database.transaction.url,
          '',
          '# psql',
          database.psql,
        ].join('\n')
      : '',
  }

  const tabs: Array<[Tab, string]> = [
    ['next', 'Next.js'],
    ['vite', 'Vite'],
    ['js', 'supabase-js'],
  ]
  if (database) tabs.push(['postgres', 'Postgres'])

  return (
    <>
      <button
        onClick={() => setOpen(true)}
        className="flex items-center gap-2 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground"
      >
        <Plug className="h-4 w-4" /> Connect
      </button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Connect to your project</DialogTitle>
            <DialogDescription>
              {database
                ? 'Works with the standard supabase-js client, and with any Postgres client over TLS.'
                : 'Works with the standard supabase-js client. A direct Postgres connection from outside the server is not available: the platform operator has not enabled it.'}
            </DialogDescription>
          </DialogHeader>
          <div className="flex gap-1 border-b border-border">
            {tabs.map(([id, label]) => (
              <button
                key={id}
                onClick={() => {
                  setTab(id)
                  setCopied(false)
                }}
                className={`border-b-2 px-3 py-2 text-sm ${
                  tab === id ? 'border-brand text-foreground' : 'border-transparent text-muted-foreground'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <pre className="max-w-full overflow-x-auto rounded-md border border-border bg-background p-3 text-xs">
            {snippets[tab]}
          </pre>
          {tab === 'postgres' && database && (
            <div className="space-y-1 text-xs text-muted-foreground">
              <p>
                The user name <code>{database.user}</code> is what selects this project. Replace{' '}
                <code>[YOUR-PASSWORD]</code> with the project&apos;s database password; special characters must be
                percent-encoded in a URL.
              </p>
              <p>
                TLS is required: a plain connection is refused. <code>sslmode={database.sslmode}</code> —{' '}
                {database.sslNote}
              </p>
            </div>
          )}
          <button
            onClick={() => {
              void navigator.clipboard.writeText(snippets[tab])
              setCopied(true)
            }}
            className="flex w-fit items-center gap-2 rounded-md border border-border px-3 py-1.5 text-sm hover:bg-accent"
          >
            <Copy className="h-4 w-4" /> {copied ? 'Copied' : 'Copy'}
          </button>
        </DialogContent>
      </Dialog>
    </>
  )
}
