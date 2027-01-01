'use client'

import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { startTransition } from 'react'

import { BrandLogo } from '@/components/brand'

/**
 * Shown when a page throws while rendering. Without it Next shows its bare "Application error"
 * page, which has no links. The error itself is deliberately not printed: a server error message can
 * carry SQL, paths or names of other tenants, and Next already logs it with its digest.
 *
 * Try again must re-request the server render. reset() alone re-renders from the RSC payload the
 * browser already holds, and for a server error that payload is the error, so no request would go
 * out. router.refresh() fetches a fresh payload; both run in one transition so the boundary resets
 * when it arrives. (A failing root layout is handled by global-error.)
 */
export default function ErrorPage({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const router = useRouter()
  return (
    <div className="min-h-screen bg-background">
      <header className="border-b border-border">
        <div className="flex h-12 items-center px-4">
          <BrandLogo />
        </div>
      </header>
      <main className="mx-auto flex max-w-lg flex-col items-center px-6 py-24 text-center">
        <h1 className="text-xl font-semibold text-foreground">Something went wrong</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          The page could not be shown. You can try again, or go back.
        </p>
        <div className="mt-6 flex gap-3 text-sm">
          <button
            type="button"
            onClick={() =>
              startTransition(() => {
                router.refresh()
                reset()
              })
            }
            className="rounded-md border border-border px-3 py-1.5 text-muted-foreground hover:text-foreground"
          >
            Try again
          </button>
          <Link href="/organizations" className="rounded-md bg-brand px-3 py-1.5 font-medium text-brand-foreground">
            Back to Organizations
          </Link>
          <Link href="/" className="rounded-md border border-border px-3 py-1.5 text-muted-foreground hover:text-foreground">
            Home
          </Link>
        </div>
      </main>
    </div>
  )
}
