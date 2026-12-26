/**
 * Which database holds a project's data, and what its database container is called.
 *
 * Projects born before the POSTGRES_DB fix keep it in `postgres`; every project born since keeps it
 * in `supabase_multitenant`. Guessing one of them backs up an empty database, or hands a client a
 * URL that lands in one, and reports success. The running db container is the source of truth (it
 * is what auth and rest actually connect to); the value stored in the panel's own database has been
 * seen to disagree with it. This is the one place that name is derived: backups and the external
 * database endpoint both read it from here.
 */

export function databaseFromEnvLines(envLines: string[]): string {
  for (const line of envLines) {
    const match = /^POSTGRES_DB=(.+)$/.exec(line.trim())
    if (match && /^[A-Za-z0-9_]+$/.test(match[1])) return match[1]
  }
  return 'postgres'
}

/** The `docker inspect` arguments that print a project's db container environment, `KEY=value` per line. */
export function inspectEnvArgs(slug: string): string[] {
  return ['inspect', '--format', '{{range .Config.Env}}{{println .}}{{end}}', `${slug}-db`]
}
