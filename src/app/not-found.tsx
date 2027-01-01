import Link from 'next/link'

import { BrandLogo } from '@/components/brand'

/**
 * Shown for any unknown path and for every `notFound()` in the app (a missing project, an
 * organization you are not in, /admin for a non-administrator). It is the same page in all those
 * cases on purpose, and it names nothing about the page that was asked for.
 */
export default function NotFound() {
  return (
    <div className="min-h-screen bg-background">
      <header className="border-b border-border">
        <div className="flex h-12 items-center px-4">
          <BrandLogo />
        </div>
      </header>
      <main className="mx-auto flex max-w-lg flex-col items-center px-6 py-24 text-center">
        <h1 className="text-xl font-semibold text-foreground">Page not found</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          It does not exist, or you do not have access to it.
        </p>
        <div className="mt-6 flex gap-3 text-sm">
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
