'use client'

/**
 * Last-resort fallback: shown when the root layout itself throws (or error.tsx does), which
 * replaces the whole document, so it brings its own <html> and <body> and cannot rely on the
 * layout's fonts or providers. Plain anchors are used on purpose: they do a full page load, which
 * is what recovers a broken layout. Like error.tsx it never prints the error message or digest,
 * which can carry SQL, paths or names of other tenants.
 */
/* eslint-disable @next/next/no-html-link-for-pages -- see above: a full page load is the point */
export default function GlobalError() {
  const link = { color: 'inherit', border: '1px solid #888', borderRadius: 6, padding: '6px 12px' }
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          minHeight: '100vh',
          fontFamily: 'system-ui, sans-serif',
          background: '#0a0a0a',
          color: '#fafafa',
        }}
      >
        <main style={{ maxWidth: 512, margin: '0 auto', padding: '96px 24px', textAlign: 'center' }}>
          <h1 style={{ fontSize: 20, fontWeight: 600 }}>Something went wrong</h1>
          <p style={{ marginTop: 8, fontSize: 14, opacity: 0.7 }}>
            The page could not be shown. You can try again, or go back.
          </p>
          <div style={{ marginTop: 24, display: 'flex', gap: 12, justifyContent: 'center', fontSize: 14 }}>
            <button
              type="button"
              onClick={() => window.location.reload()}
              style={{ ...link, background: 'transparent', cursor: 'pointer', font: 'inherit' }}
            >
              Try again
            </button>
            <a href="/organizations" style={link}>
              Back to Organizations
            </a>
            <a href="/" style={link}>
              Home
            </a>
          </div>
        </main>
      </body>
    </html>
  )
}
