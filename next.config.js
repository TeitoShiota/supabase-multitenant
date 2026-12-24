/**
 * Security headers.
 *
 * Everywhere: nosniff, a referrer policy and HSTS (browsers ignore HSTS over plain http, so local
 * http access keeps working).
 *
 * Panel pages only: a Content-Security-Policy and X-Frame-Options DENY. Studio is proxied through
 * the panel (path /gateway/studio/*, or a project's Studio host, where the proxy injects
 * x-studio-gateway) and ships its own scripts and framing needs, so it is excluded from both rules.
 * The panel itself never frames anything and is framed by nobody.
 *
 * script-src keeps 'unsafe-inline' because Next injects inline bootstrap scripts and the root layout
 * sets the theme before paint; a nonce would force every page to render dynamically. Everything else
 * stays locked to the origin. 'unsafe-eval' is development only (React refresh).
 */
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
      ],
    },
    {
      source: '/((?!gateway/studio).*)',
      missing: [{ type: 'header', key: 'x-studio-gateway' }],
      headers: [
        { key: 'Content-Security-Policy', value: csp },
        { key: 'X-Frame-Options', value: 'DENY' },
      ],
    },
  ]
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  headers: async () => securityHeaders(),

  // Enable standalone output for Docker deployment
  // Note: This is ignored during development (npm run dev)
  output: 'standalone',

  typescript: {
    ignoreBuildErrors: false,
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