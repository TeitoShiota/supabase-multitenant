# ADR-0004 — External database access: one shared Supavisor, TLS, routed by username

**Status:** Proposed — 2026-12-24
**Issue:** #164 (project databases are unreachable from outside the host)
**Related:** ADR-0003 (shared infrastructure plane), spec 011 US12

## Context

A project's Postgres publishes no host port, so `supabase db push`, Prisma migrations, `psql` and
any BI tool only work from the host itself. Spec 011 lists three candidate designs and leaves the
choice to the plan:

1. a **shared Supavisor** (ADR-0003 phase 2, #121),
2. a per-tenant **Traefik TCP route selected by SNI**,
3. a per-tenant **TCP proxy** on its own host port.

Constraints that decide it:

- Postgres clients do **not** send SNI until after an `SSLRequest` round trip, and several common
  ones (older `libpq`, JDBC without `sslmode`, Prisma's engine) never send a usable one. An SNI route
  therefore cannot be the only way in, and it needs a wildcard DNS name and certificate per tenant.
- A per-tenant host port exhausts the port range at tenant count N and has to be opened in every
  firewall in front of the host.
- ADR-0003 already puts the pooler on the shared plane. Supavisor is built for exactly this: one
  process, many tenants, the tenant picked from the **user name** (`postgres.<tenant>`), the same
  convention Supabase Cloud uses, so `supabase db push --db-url` works unchanged.

## Decision

Run **one** Supavisor container (`smbt-shared-pooler`) for the whole platform and publish two ports
on it: session mode (default 5432) and transaction mode (default 6543).

- **Routing: by user name only.** A client connects as `postgres.<slug>`; Supavisor resolves the
  tenant whose `external_id` is `<slug>`. No SNI routing is configured, so every client works.
- **TLS is mandatory.** Each tenant is registered with `enforce_ssl: true`, so a client that does
  not negotiate TLS is refused. The certificate and key are mounted from configurable host paths
  (`EXTERNAL_DB_TLS_CERT_PATH` / `EXTERNAL_DB_TLS_KEY_PATH`). When unset the panel generates a
  self-signed pair under the shared directory, which is enough for `sslmode=require` and for the
  preview; `sslmode=verify-full` needs a certificate whose name matches `EXTERNAL_DB_HOST`.
- **Opt-in.** Nothing happens unless `EXTERNAL_DB_HOST` is set. An install that does not want an
  open database port never starts the pooler and the Connect dialog keeps saying it is unavailable.
- **One login per tenant.** Each tenant is registered with `require_user: true` and a single user,
  `postgres`, whose password is the project's own `POSTGRES_PASSWORD`. Service roles
  (`supabase_admin`, `authenticator`, `supabase_auth_admin`, ...) cannot be reached through the
  pooler even though they share a password in the template, and no `pgbouncer.get_auth` dependency
  is needed. Credentials of project A against `postgres.<B>` fail the password check against B's
  stored secret and reveal nothing about B.
- **Metadata.** Supavisor keeps its own state in a database named `_supabase`. It gets a private
  sidecar Postgres (`smbt-shared-pooler-db`, own volume, own random password) on a private network.
  The pooler holds no control-plane credentials and the panel needs no CREATEROLE/CREATEDB rights
  on its own database.
- **Lifecycle.** The panel owns the container the way it owns the shared gateway: the pooler joins
  each tenant's compose network when the tenant deploys (as `<slug>-db` is only resolvable there),
  the tenant is registered through Supavisor's authenticated management API (JWT, HS256, secret
  generated into a `0600` file; the API is never published, the panel calls it with `docker exec`
  and passes secrets on stdin, not argv), and de-registered and detached on delete. A failure to register one
  tenant is logged and skipped, never fails the deploy or another tenant (constitution II). An admin
  route re-derives every registration from the database, like `POST /api/gateway/sync`.

## Consequences

- The pooler is attached to every tenant network, like the gateway. A tenant's own containers can
  therefore reach `smbt-shared-pooler`. Its management API is JWT-protected with a random per-install
  secret and its tenants are protected by their own password, so this adds no credential-free path;
  it is recorded here so a future change does not weaken either.
- The tenant password is stored (Supavisor encrypts it with a per-install `VAULT_ENC_KEY`).
  Rotating a project's database password needs a pooler sync; the sync route does it.
- Rate and connection limits come from Supavisor's per-tenant `default_max_clients` and
  `default_pool_size`, set conservatively and overridable per install.
- One more shared container (~250 MiB idle, see `docs/reference/service-footprint.md`) when the
  feature is on, instead of one per project.
- The SNI route stays open as a later addition for clients that can use it; nothing here blocks it.

## Alternatives rejected

- **SNI route per tenant:** see Context; unusable for clients without SNI, wildcard cert per tenant.
- **TCP proxy per tenant:** port exhaustion and firewall churn.
- **`require_user: false` with `auth_query`:** exposes every login role of the template, not only
  `postgres`.
