/**
 * Security headers.
 *
 * Everywhere: nosniff, a referrer policy and HSTS (browsers ignore HSTS over plain http, so local
 * http access keeps working).
 *
 * Also everywhere: X-Frame-Options DENY. The panel frames nothing and is framed by nobody, and Studio
 * (proxied through the panel under /gateway/studio/*, or on a project's Studio host where the proxy
 * injects x-studio-gateway) sends DENY and frame-ancestors 'none' itself. The panel's own login and
 * register pages are also served on the Studio host, so framing must stay denied there too.
 *
 * Panel pages only: a Content-Security-Policy. Studio ships its own scripts and policy, so the
 * /gateway/studio/ subtree is excluded, and so are Studio responses on a project's Studio host: a
 * request there carries x-studio-gateway AND the session cookie (middleware.ts rewrites only those
 * into Studio). A signed-out visitor on the Studio host is served the panel's own sign-in pages,
 * which get the panel CSP like on the panel host. The sign-in routes (/auth/*, /api/auth/*) get it on
 * a Studio host whatever the cookie looks like, because Next and middleware.ts parse malformed
 * session cookies differently. SESSION_COOKIE_NAME is duplicated here because
 * this file cannot import the TS module; a test pins the two together.
 *
 * script-src keeps 'unsafe-inline' because Next injects inline bootstrap scripts and the root layout
 * sets the theme before paint; a nonce would force every page to render dynamically. Everything else
 * stays locked to the origin. 'unsafe-eval' is development only (React refresh).
 */
const SESSION_COOKIE_NAME = 'smbt-session'

function securityHeaders() {
  const dev = process.env.NODE_ENV !== 'production'
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ''}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ')
  return [
    {
      source: '/:path*',
      headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
        { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
        { key: 'X-Frame-Options', value: 'DENY' },
      ],
    },
    {
      // Anchored: /gateway/studiox and /gateway/studio-foo are panel paths and keep the CSP.
      source: '/((?!gateway/studio(?:/|$)).*)',
      missing: [{ type: 'header', key: 'x-studio-gateway' }],
      headers: [{ key: 'Content-Security-Policy', value: csp }],
    },
    {
      // Studio host without a session: the panel's sign-in form, not Studio.
      source: '/((?!gateway/studio(?:/|$)).*)',
      has: [{ type: 'header', key: 'x-studio-gateway' }],
      missing: [{ type: 'cookie', key: SESSION_COOKIE_NAME, value: '.+' }],
      headers: [{ key: 'Content-Security-Policy', value: csp }],
    },
    {
      // The sign-in routes on a Studio host, whatever the Cookie header looks like. Next parses cookies
      // for has/missing with its own parser while middleware.ts uses RequestCookies, and they disagree
      // on malformed values (`smbt-session=%`, an empty duplicate, `smbt-session =x`). A sibling host
      // under the cookie's parent domain can toss such a cookie, so the rule above cannot be the only
      // thing between the credential form and a missing CSP. Signed in, the gateway answers /auth with
      // a redirect, so this costs Studio nothing.
      source: '/(auth|api/auth)/:path*',
      has: [{ type: 'header', key: 'x-studio-gateway' }],
      headers: [{ key: 'Content-Security-Policy', value: csp }],
    },
  ]
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Header sources match case-insensitively by default, but the app router does not: without this,
  // /GATEWAY/STUDIO/x (a panel 404) would be treated as Studio and served without the panel CSP.
  experimental: { caseSensitiveRoutes: true },

  headers: async () => securityHeaders(),

  // Enable standalone output for Docker deployment
  // Note: This is ignored during development (npm run dev)
  output: 'standalone',

  typescript: {
    ignoreBuildErrors: false,
  },
  experimental: {
    // middleware.ts matches every route, so Next clones each request body for it and silently
    // cuts the clone at 10 MiB, which truncates a function archive (ADR-0004). Raise it above the
    // largest archive the functions route accepts (FUNCTIONS_MAX_UPLOAD_BYTES is capped at 64 MiB,
    // plus tar overhead); the route also refuses a body shorter than its Content-Length.
    middlewareClientMaxBodySize: '100mb',
  },
  webpack: (config) => {
    // Exclude supabase directories from build
    config.module.rules.push({
      test: /\.tsx?$/,
      exclude: [/supabase-core/, /supabase-projects/],
    })
    return config
  },
}

module.exports = nextConfig