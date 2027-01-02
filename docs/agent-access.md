# Programmatic access: API tokens

A person uses the panel in a browser. An agent or a script has no browser, so it needs a credential
of its own — that is what an API token is. A token acts **as the platform**, with the rights of the
account that minted it, without carrying a password or a cookie.

## Creating one

Sign in to the panel (or send an existing `admin` token) and:

```bash
curl -sS -X POST https://<panel-host>/api/tokens \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer <your-token>" \
  -d '{"name":"coding-agent","scope":"admin"}'
```

The response contains `token` **once**. It is not stored in readable form anywhere — a lost token is
replaced, not recovered. Then use it on every call:

```bash
curl -sS https://<panel-host>/api/tokens -H "Authorization: Bearer smbt_..."
```

## Scopes

`read` < `write` < `admin`. `admin` is required for anything that reaches into a project's data
(SQL, user creation, credentials). A weaker token is refused with 403, not silently downgraded.

A token is **not** a frozen permission: the minting account's `users.role` is re-read on every
request, so demoting an account immediately disables the tokens it minted.

## Endpoints

| Purpose | Call |
| --- | --- |
| List your tokens (no secrets) | `GET /api/tokens` |
| Create a token | `POST /api/tokens` `{"name":"…","scope":"admin","expiresInDays":30}` |
| Revoke a token | `DELETE /api/tokens/<id>` |
| Everything a client needs for a project | `GET /api/projects/<slug>/credentials` |
| Run SQL as the platform | `POST /api/projects/<slug>/sql` `{"sql":"select 1","format":"unaligned"}` |
| Create an end user in a project's Auth | `POST /api/projects/<slug>/auth/users` `{"email":"…","password":"…"}` |
| Organizations (create, list, delete) | `POST`/`GET /api/platform/organizations`, `DELETE /api/platform/organizations/<id>` |
| Projects (create, list, get, delete) | `POST`/`GET /api/platform/projects`, `GET`/`DELETE /api/platform/projects/<id>` |
| Deploy a project | `POST /api/platform/projects/<id>/deploy` |
| Backups (create, list) | `POST`/`GET /api/platform/projects/<id>/backups` `{"kind":"database"}` |

`<slug>` and `<id>` are interchangeable everywhere: the path segment is looked up as a slug first,
then as an id. `format: "unaligned"` returns one value per line (`psql -tA`) — use it in scripts, so
you never have to parse a human-readable table (and never mistake its header row for the value).

## Verifying the platform after a change

```bash
python3 scripts/e2e-platform.py            # add --keep to leave the project for inspection
```

That is the whole lifecycle with nothing but a superadmin token: create an organization, create a
project inside it, deploy, create a table and write rows through SQL, read and write through the
REST API with the anon and service_role keys, create an end user and sign that user in for a real
access token, take a database backup, then delete the project and the organization — asserting every
step (21 of them), and cleaning up after itself if one fails. Run it after every deploy; it is the
difference between "the tests pass" and "the platform works".

`GET /credentials` returns the API URL with `anon`/`service_role` keys, the Studio URL, and the
database connection facts, so nothing has to be copied out of a container by hand. The database
address is the **in-network** one (`db:<port>`); the port is not published on the host, and the SQL
endpoint means most work does not need it:

```bash
docker run --rm --network <slug>_default postgres:16-alpine psql "postgresql://postgres:…@db:13120/supabase_multitenant"
```

Every SQL statement and user creation is written to the audit log with the token, the project and
the account behind it. An unreviewable path to arbitrary SQL is not a feature.

## Project tokens: a pipeline credential for one project

A platform token reaches every project. A CI job that only has to ship an edge function or set a
variable should not hold that. Mint a **project token** instead (ADR-0006): it is bound to one
project, has scope `read` or `write`, always expires (default 90 days, at most 365), and is hashed at
rest like the platform token.

| Scope | What it can do |
| --- | --- |
| `read` | list the project's edge functions |
| `write` | also deploy, read and delete functions, and read and write function secrets and project variables |

It is accepted on exactly eight handlers: `GET|POST /api/projects/<id>/functions`,
`GET|DELETE /api/projects/<id>/functions/<name>`, `GET|POST /api/projects/<id>/functions/env` and
`GET|POST /api/projects/<id>/env`. Everywhere else it gets 403, including every platform route, and a
project token cannot mint, list or revoke tokens.

A token write to `POST /api/projects/<id>/env` or `/functions/env` **merges**: it sets the keys in the
body and leaves every other variable alone, so `{"CI_FLAG":"1"}` adds one variable. A panel session
still saves the full set, where a missing key is removed, so removing a variable is done in the panel.
Keys must be identifiers and values single-line strings (no CR, LF or NUL), or the call is a 400 that
names the key. Writes to one project run one at a time, so parallel CI jobs that each set a different
variable all end up in the project. Provider, MFA and Studio AI saves, deploy and the storage repair
write the same file and records under the same per-project owner, so a token write and a panel save of the
same key cannot leave the file and the database disagreeing. A failed write is a 500 with a fixed text;
the cause is in the panel's server log.

```bash
# Minted by a person with project:update in the project's organization (a panel session, or an admin platform token):
curl -sS -X POST https://<panel-host>/api/projects/<id>/tokens \
  -H 'Content-Type: application/json' -H "Authorization: Bearer <platform-token>" \
  -d '{"name":"ci deploy","scope":"write","expiresInDays":30}'
# -> {"token":"smbt_…","record":{…}}   the secret is shown once

curl -sS -X POST https://<panel-host>/api/projects/<id>/functions \
  -H 'Content-Type: application/json' -H "Authorization: Bearer <project-token>" \
  -d '{"name":"hello","source":"Deno.serve(() => new Response(\"hi\"))"}'
```

`GET /api/projects/<id>/tokens` lists them (no secrets) and `DELETE /api/projects/<id>/tokens/<tokenId>`
revokes one. Like a platform token, a project token is not a frozen permission: its effective rights
are the scope intersected with what its creator holds **now** in the project's organization, so
demoting or removing the creator, or disabling the account, cuts it at once. A `write` token can read
the project's variables, which include its service-role key; treat it as a secret of that project.
Deploys and variable writes made with a token carry the token id in the audit log.

## Known gap

There is no panel page for tokens yet: mint the first one with a browser session against
`POST /api/tokens`, then use that token for everything else. A page under Settings is the next step.
Project tokens have no page either; use the routes above.
