# External database access

Reach a project's Postgres from outside the host (`psql`, `supabase db push`, migrations, BI tools)
over TLS. Design and rejected alternatives: [ADR-0004](adr/0004-external-database-access.md).

## Turn it on

Set `EXTERNAL_DB_HOST` (see `.env.example` for the other `EXTERNAL_DB_*` settings) and deploy or
re-deploy a project, or call `POST /api/external-db/sync` as a system admin. The panel then starts
two containers it owns, `smbt-shared-pooler` (Supavisor) and `smbt-shared-pooler-db` (its private
metadata database) on a private network, adds one tiny TCP relay per project (`<slug>-xr`) that
sits on that private network and the project's own network, and registers the project. The pooler
itself never joins a project network, so nothing running in a project can reach its Erlang
distribution port, management API, plaintext proxy ports or routing table.

Nothing is started and no port is published while `EXTERNAL_DB_HOST` is unset. Unsetting it again
and then deploying or deleting any project, or running the sync, removes the pooler, its metadata
database and every relay and un-publishes the ports; data, certificates and secrets are kept, so
setting it again registers every project afresh. A malformed value is not "unset": nothing is removed
and the error is reported.

`supabase db push` works through the endpoint: on every registration and sync the panel makes sure
the project's `postgres` role has `CREATE` on the project's database (to create
`supabase_migrations`) and on schema `public` (every ordinary migration), so the endpoint does not
depend on deploy's shared-gateway step having run.

All three images (Supavisor, the metadata Postgres, the relay) are pinned by digest. The relay sits
on every project network, so it is never pulled by a movable tag. Bump the tag and digest together.

## Connect

Open the project's **Connect** dialog, **Postgres** tab:

```
postgresql://postgres.<project-slug>:[YOUR-PASSWORD]@<host>:5432/<database>?sslmode=require   # session
postgresql://postgres.<project-slug>:[YOUR-PASSWORD]@<host>:6543/<database>?sslmode=require   # transaction
```

- The **user name selects the project**, not the host name: no DNS or SNI setup per project.
- Use session mode (5432) for migrations and `supabase db push`; transaction mode (6543) for
  serverless clients.
- The password is the project's `postgres` password. The panel never shows it here.
- `<database>` is the project's real database (its `POSTGRES_DB`, `supabase_multitenant` for current
  projects, `postgres` for older ones). The dialog reads it from the running project; when the project
  is stopped it shows no endpoint rather than a URL that lands in an empty database.
- Plain (non-TLS) connections are refused.

## Certificates

| Setting | `sslmode` | What you get |
| --- | --- | --- |
| no `EXTERNAL_DB_TLS_*` | `require` | Encrypted. The certificate is self-signed, so a man in the middle is not detected. |
| `EXTERNAL_DB_TLS_CERT_PATH` + `EXTERNAL_DB_TLS_KEY_PATH` for `EXTERNAL_DB_HOST` | `verify-full` | Encrypted and verified against the host name. Use this in production. |

After changing the host, ports or certificate, deploy any project or run the sync: the pooler is
recreated (the certificate's content is part of that check, so a renewal is picked up) and every
project stays registered. An unchanged configuration leaves the pooler alone, because restarting it
would cut live connections.

## Operating notes

- Publish on a specific interface with `EXTERNAL_DB_BIND` and firewall the two ports.
- Each project is capped at 100 client connections and a pool of 10 server connections.
- `pooler.env` (0600, in `<DATA_PATH>/shared/pooler/`) holds the pooler's secrets. Back it up with
  the data directory: its `VAULT_ENC_KEY` encrypts the stored project passwords.
- The pooler's metadata database lives in the Docker volume `smbt-shared-pooler-pgdata`, outside the
  data directory. Switching the feature off keeps it. If `pooler.env` is lost and generated again, the
  panel realigns the metadata role's password and logs that the other projects must be registered
  again (their next deploy, or `POST /api/external-db/sync`). To start from nothing, switch the
  feature off and run `docker volume rm smbt-shared-pooler-pgdata`.
- Restoring `pooler.env` from an older backup, recreating the metadata volume, or renewing the
  certificate are all safe: the panel notices that the stored state no longer matches (it keeps an
  identity record in the volume), registers every project again on the next deploy or
  `POST /api/external-db/sync`, and restarts the pooler once if its tables are gone.
- The certificate and key are checked before the running pooler is touched. They must be PEM text
  (no DER, no byte order mark), the key unencrypted and matching, the signature SHA-256 or stronger,
  the key RSA 2048 or larger or EC P-256 / P-384 (Ed25519, secp256k1, brainpool and P-521 are
  refused: the supabase CLI or libpq rejects them), a SAN entry for `EXTERNAL_DB_HOST` matched label
  by label (the CN alone does not count; a wildcard must be a whole first label, like `*.example.com`),
  no unknown critical extension, keyUsage with digitalSignature and extendedKeyUsage with serverAuth
  when present (`anyExtendedKeyUsage` alone and an `nsCertType` without SSL server are refused, as
  OpenSSL refuses them for a server), and inside its validity period. The certificate file is served
  as the chain, so give it the full chain, leaf first (`fullchain.pem`, not `cert.pem`). The path
  is judged by `openssl verify -purpose sslserver` for `EXTERNAL_DB_HOST` (the library behind psql),
  with the self-signed blocks, and the blocks whose issuer is not in the file, as trust anchors. Block
  order, repeated blocks and a cross-signed copy of the root therefore do not matter, as they do not
  to a client. Blocks that are neither the leaf nor self-signed also need a SHA-2 signature and an
  allowed key. A certificate that is not self-signed and has no issuer after it is refused (use
  `fullchain.pem`). A missing intermediate above the last block in the file is not detected: that block
  is treated as a top certificate. A cross-signed copy of a root only helps a client that trusts the older root when
  the self-signed root is left out of the file: with the self-signed root first, OpenSSL takes it as
  the first matching issuer and an old-root-only client fails with `unknown CA`.
  What the check does not do: it does not match the root against a trust store (the client supplies
  the root), it does not check revocation, and it covers libpq/OpenSSL and the supabase CLI only (a
  Go client refuses a negative serial number; RSA-PSS signed certificates are refused here although
  both clients accept them). Anything else, a dangling link or a directory is refused with the path
  named and the running pooler is left alone. The checked bytes are copied to
  `<DATA_PATH>/shared/pooler/tls-operator/` and the pooler mounts those copies, so the files only
  need to be readable by the panel (a file bind works) and the Docker host never reads your path. A
  renewal is picked up by the next deploy or sync; run the sync from your renewal hook. The previous
  pooler is kept until the new one is healthy and is put back if the new one fails to start.
- `<DATA_PATH>` may contain only letters, digits and `. _ - /`, because the pooler mounts files from it.
- A project whose registration fails is skipped and reported by the sync; the others carry on.
