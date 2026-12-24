# External database access

Reach a project's Postgres from outside the host (`psql`, `supabase db push`, migrations, BI tools)
over TLS. Design and rejected alternatives: [ADR-0004](adr/0004-external-database-access.md).

## Turn it on

Set `EXTERNAL_DB_HOST` (see `.env.example` for the other `EXTERNAL_DB_*` settings) and deploy or
re-deploy a project, or call `POST /api/external-db/sync` as a system admin. The panel then starts
two containers it owns, `smbt-shared-pooler` (Supavisor) and `smbt-shared-pooler-db` (its private
metadata database), joins the pooler to each project's network and registers the project.

Nothing is started and no port is published while `EXTERNAL_DB_HOST` is unset.

## Connect

Open the project's **Connect** dialog, **Postgres** tab:

```
postgresql://postgres.<project-slug>:[YOUR-PASSWORD]@<host>:5432/postgres?sslmode=require   # session
postgresql://postgres.<project-slug>:[YOUR-PASSWORD]@<host>:6543/postgres?sslmode=require   # transaction
```

- The **user name selects the project**, not the host name: no DNS or SNI setup per project.
- Use session mode (5432) for migrations and `supabase db push`; transaction mode (6543) for
  serverless clients.
- The password is the project's `postgres` password. The panel never shows it here.
- Plain (non-TLS) connections are refused.

## Certificates

| Setting | `sslmode` | What you get |
| --- | --- | --- |
| no `EXTERNAL_DB_TLS_*` | `require` | Encrypted. The certificate is self-signed, so a man in the middle is not detected. |
| `EXTERNAL_DB_TLS_CERT_PATH` + `EXTERNAL_DB_TLS_KEY_PATH` for `EXTERNAL_DB_HOST` | `verify-full` | Encrypted and verified against the host name. Use this in production. |

After changing the host, ports or certificate, run the sync: the pooler is recreated and every
project is re-registered.

## Operating notes

- Publish on a specific interface with `EXTERNAL_DB_BIND` and firewall the two ports.
- Each project is capped at 100 client connections and a pool of 10 server connections.
- `pooler.env` (0600, in `<DATA_PATH>/shared/pooler/`) holds the pooler's secrets. Back it up with
  the data directory: its `VAULT_ENC_KEY` encrypts the stored project passwords.
- A project whose registration fails is skipped and reported by the sync; the others carry on.
