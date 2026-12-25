import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

/**
 * Tenant isolation suite (`npm run test:isolation`).
 *
 * Runs the real route handlers against a real, throwaway Postgres (ISOLATION_DATABASE_URL) with only
 * the session and the shell/Docker edge replaced, and writes a JSON + JUnit report that is kept as
 * audit evidence: reports/isolation/<date>.json and .xml.
 */
const stamp = new Date().toISOString().slice(0, 10)

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/isolation/**/*.test.ts'],
    setupFiles: ['tests/isolation/setup.ts'],
    globals: false,
    // One database, one file at a time: the cases truncate and reseed it.
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
    env: process.env.ISOLATION_DATABASE_URL ? { DATABASE_URL: process.env.ISOLATION_DATABASE_URL } : {},
    reporters: ['default', 'json', 'junit'],
    outputFile: {
      json: `reports/isolation/${stamp}.json`,
      junit: `reports/isolation/${stamp}.xml`,
    },
  },
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
})
