/**
 * The suite truncates every table of the database it runs against. It therefore refuses anything
 * that is not clearly a throwaway database: it must be named explicitly (ISOLATION_DATABASE_URL,
 * never the ambient DATABASE_URL a developer may have pointing at a real panel) and the database
 * name must say so.
 */
export function assertThrowawayDatabase(isolationUrl: string | undefined, effectiveUrl: string | undefined): void {
  if (!isolationUrl) {
    throw new Error(
      'ISOLATION_DATABASE_URL is not set. The isolation suite needs a throwaway Postgres whose schema ' +
        'was applied with `prisma db push` (see docs/TESTING.md). It never falls back to DATABASE_URL.'
    )
  }
  let name: string
  try {
    name = decodeURIComponent(new URL(isolationUrl).pathname.replace(/^\//, ''))
  } catch {
    throw new Error('ISOLATION_DATABASE_URL is not a valid URL')
  }
  if (!/(^|[_-])(iso|isolation|test|throwaway|tmp)([_-]|$)/i.test(name)) {
    throw new Error(
      `Refusing to truncate database "${name}": the name must contain a whole word iso, isolation, test, ` +
        'throwaway or tmp (e.g. smt_iso). Point ISOLATION_DATABASE_URL at a throwaway database.'
    )
  }
  if (effectiveUrl !== isolationUrl) {
    throw new Error('DATABASE_URL does not equal ISOLATION_DATABASE_URL: the suite would not run where it says it runs.')
  }
}
