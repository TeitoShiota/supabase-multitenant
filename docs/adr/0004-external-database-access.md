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
- **Isolation: the pooler never joins a tenant network.** Anything listening in a container that
  sits on every `<slug>_default` network is reachable from every tenant's containers: the
  Erlang distribution port (the cookie baked into the public image gives code execution), the
  management API and Supavisor's internal plaintext proxy ports (which skip `enforce_ssl`). So the
  pooler and its metadata database live on one private network, and each project gets a relay
  (`<slug>-xr`, `alpine/socat`) that is on the private network and on that project's network, listens on
  one port and forwards to `<slug>-db` only. A random per-install `RELEASE_COOKIE` is kept in
  `pooler.env`, and every container created here runs with `net.ipv4.ip_forward=0` and
  `no-new-privileges`. The metadata database gets its own `pooler-db.env` with its one password, not
  the pooler's secrets, and all three images are pinned by digest (the relay is on every tenant
  network and sees the plaintext between pooler and database).
- **`db push` and the grants.** `supabase db push` creates `supabase_migrations` in the project
  database, which the project's `postgres` role may not do on a project created with
  `POSTGRES_DB=supabase_multitenant`. Registration (and every sync) leaves it with `CREATE` on that
  database and on schema `public`, which every ordinary migration needs (idempotent, probed
  first). Only the `postgres` role is touched (`grant create` on the database, `grant create, usage`
  on `public`): the API roles' grants and any revoke the project made on them are left as they are,
  and no default privileges are changed. Deploy's own `public` grants live inside the shared-gateway step, which can fail or be
  skipped, so the endpoint does not rely on them.
- **Delete owns the project.** Registration (deploy, sync) runs under the project's lifecycle lock
  and is refused while a delete runs, or when the folder is already gone, so a relay is never
  created on a network a delete is removing.
- **Database name.** The URL names the project's real database, read from its running db container
  (the same source backups use), not an assumed `postgres`.
- **Lifecycle.** The panel owns the containers the way it owns the shared gateway: the relay is
  created when the tenant deploys, the tenant is registered through Supavisor's authenticated management API (JWT, HS256, secret
  generated into a `0600` file; the API is never published, the panel calls it with `docker exec`
  and passes secrets on stdin, not argv), and de-registered and detached on delete. A failure to register one
  tenant is logged and skipped, never fails the deploy or another tenant (constitution II). An admin
  route re-derives every registration from the database, like `POST /api/gateway/sync`.

## Consequences

- A tenant's own containers can reach only their own project's relay, which forwards to their own
  database: no new path to the pooler or to another tenant. A future change must not attach the
  pooler (or anything else with listeners) to a tenant network.
- Changing any pooler input (host, ports, bind, certificate content, cookie) replaces the pooler;
  the relays and registrations live outside it and survive.
- The tenant password is stored (Supavisor encrypts it with a per-install `VAULT_ENC_KEY`).
  Rotating a project's database password needs a pooler sync; the sync route does it.
- Rate and connection limits come from Supavisor's per-tenant `default_max_clients` and
  `default_pool_size`, set conservatively and overridable per install.
- **State outside `DATA_PATH`.** The pooler's metadata lives in the Docker volume
  `smbt-shared-pooler-pgdata`, which is not under `DATA_PATH`. Switching the feature off keeps it (so
  switching on again restores every registration), and so does restoring or reinstalling `DATA_PATH`.
  Postgres reads `POSTGRES_PASSWORD` only when it first initialises a volume, so `pooler.env` and the
  volume can disagree after such a restore. On every ensure the panel therefore sets the `supavisor`
  role's password from `pooler-db.env` over the container's local socket (statement on stdin), and
  refuses a `pooler.env` whose two copies of that password differ. A `pooler.env` that had to be
  generated again next to a surviving volume or pooler carries a new `VAULT_ENC_KEY`, so the stored
  tenant logins are unreadable: the panel logs that once, and the tenant markers are keyed by the
  vault key, so every tenant is registered again by its next deploy or by the sync route. For a
  clean reset switch the feature off and `docker volume rm smbt-shared-pooler-pgdata`.
- **The panel's view and the pooler's state are two things that are restored separately.**
  `pooler.env` and the tenant markers (under `DATA_PATH`), the tenant rows and the pooler's
  migrations (the volume), and the certificate the pooler serves can each be restored, lost or
  recreated without the others. The volume therefore carries one small record, `smbt.state` (a random
  identity plus a one-way check value of the vault key, never the key). Every ensure compares it with
  the `pooler.env` in use. A record that is missing (an emptied or new volume) or was written under
  another key (an older `pooler.env` came back) gets a new identity, and the tenant markers are keyed
  by that identity, so none of them counts as "unchanged" and each tenant is registered again. The
  record is written only after the pooler is healthy, so a failed step is found again by the next
  call. The pooler migrates only when it starts: a volume found without its tables gets the pooler
  restarted once. Operator TLS files are checked against an allow-list before anything is replaced:
  PEM text (no byte order mark, no DER), an unencrypted key that belongs to the certificate, a SHA-2
  RSA or ECDSA signature, a key of RSA 2048+ or EC P-256/P-384 (EdDSA is refused: the supabase CLI 2.122.1
  refuses every connection to an Ed25519 or Ed448 server certificate, which would break `db push`), a subjectAltName entry that matches
  `EXTERNAL_DB_HOST` label by label (what `sslmode=verify-full` checks; the CN does not count), no
  unknown critical extension, keyUsage with digitalSignature and EKU with serverAuth when present
  (`anyExtendedKeyUsage` alone and nsCertType without SSL server are refused, as OpenSSL does for a
  server), a validity period that includes now, and a served chain whose path is judged by one
  `openssl verify -purpose sslserver -verify_hostname <host> -auth_level 2 -partial_chain` call, the
  library libpq uses (trust anchors: every self-signed block and every block whose issuer is not in
  the file; blocks that are neither leaf nor self-signed also need a SHA-2 signature and an allowed
  key; a leaf that is not self-signed needs an issuer after it). An earlier version re-implemented
  those path rules by hand (rounds 7 to 9) and was wrong in both directions: it let through chains
  clients refuse and refused chains clients accept (reordered intermediates, a critical
  certificatePolicies extension, repeated blocks, mixed name constraints, the five blocks a public CA
  serves). Considered and not done: a verify-full handshake against the new pooler before the previous
  one is dropped. It would judge the real served bytes, but it needs a second listener and a trust
  anchor for the client, and it still replaces a working pooler to find out. Residual risk: the root is
  not matched against a trust store, there is no revocation check, only libpq/OpenSSL and the supabase
  CLI are covered (the CLI accepts a negative serial number that Go's x509 refuses), RSA-PSS signed
  certificates stay refused although both clients accept them, and a single CA-issued certificate
  without its issuer stays refused. A missing intermediate above the last block in the file is not
  detected (that block counts as a top certificate). A cross-signed root helps an old-root-only client only when the
  self-signed root is left out of the file. Anything else, and a dangling link, a link loop or a
  directory, is refused with the path named (no file content in the message) and the working pooler
  keeps running. The checked bytes are copied into the panel's own `tls-operator/` directory next to
  `pooler.env` (key 0600) and those copies are what the pooler mounts, because the Docker host
  resolves an operator path itself and could see another file than the panel checked. A renewal is
  picked up by the next deploy or sync, which compares content, not paths. The old pooler is stopped
  and kept under another name until the new one is healthy; a failed start or health check puts it
  back, and a crash in between is repaired by the next call.
- One more shared container (~250 MiB idle, see `docs/reference/service-footprint.md`) when the
  feature is on, instead of one per project.
- The SNI route stays open as a later addition for clients that can use it; nothing here blocks it.

## Alternatives rejected

- **SNI route per tenant:** see Context; unusable for clients without SNI, wildcard cert per tenant.
- **TCP proxy per tenant:** port exhaustion and firewall churn.
- **`require_user: false` with `auth_query`:** exposes every login role of the template, not only
  `postgres`.
