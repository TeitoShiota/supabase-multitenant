# ADR-0006 — Project-scoped API tokens for the functions and env routes

- **Status:** Proposed
- **Date:** 2027-01-01
- **Issue:** none yet (proposed text in the PR description)

## Context

A CI job that deploys an edge function or updates a project's variables has no browser, so today it
cannot call `POST /api/projects/<id>/functions` or `/env`: those routes accept a panel session cookie
only. The existing API token (`docs/agent-access.md`, #160) is not the answer. It is a **platform**
credential: it is minted by a system administrator, acts with that administrator's authority and
reaches every project through `/credentials`, `/sql` and the platform routes. Putting it in a
pipeline hands the pipeline the whole platform.

What is missing is a credential that can do exactly two things to exactly one project.

## Decision

**A second kind of `api_tokens` row: a token with a `projectId`.** Same storage and format as the
platform token (`smbt_` + 32 random bytes, only the SHA-256 stored, a short prefix for the list, shown
once), one new nullable column:

- `api_tokens.projectId` → `projects.id`, `ON DELETE CASCADE`. A deleted project takes its tokens
  with it. `NULL` keeps today's meaning (platform token), so existing rows and installs are
  unchanged; `prisma db push` adds a nullable column.

**Scopes, allowlisted.** A project token has scope `read` or `write` (never `admin`). Each scope maps
to a fixed set of organization permissions:

| Scope | Permissions |
| --- | --- |
| `read` | `project:read` |
| `write` | `project:read`, `project:deploy`, `env:read`, `env:write` |

Anything else (an unknown scope string in the row, a future permission) grants nothing.

**The creator's authority is re-read on every use, not frozen.** The effective permissions of a
request are the scope's set **intersected with the creator's current permissions in the project's
organization**. Demoting or removing the creator, or disabling the account, cuts the token at once,
the same rule the platform token follows. A token therefore never exceeds what its creator holds, and
minting requires holding every permission of the scope.

**Where it is accepted.** Only the eight handlers of the functions and env routes (function list,
deploy, read/delete one function, function secrets read/write, project env read/write) call the new
`requireProjectAccess`, which takes a session **or** a project token. Every other route keeps
`requireProjectPermission` (session only). A token is bound to one project: a token presented for
another project id gets the same `404 Project not found` as a missing project, so it cannot be used
to probe which projects exist.

**Variable writes merge for a token.** The panel editor saves the full set it loaded, so for a session
a key left out of `POST /api/projects/<id>/env` or `POST /api/projects/<id>/functions/env` is a
deliberate removal. A pipeline names only what it sets, so a write made with a project token
**merges**: it upserts the keys in the body and never removes a key, in the database and in the
file. One CI variable therefore cannot drop the project's JWT secret, database password or API keys.
Removing a variable stays a session action. Both routes refuse, before any write, a body that is not
a JSON object, a key that is not an identifier (`[A-Za-z_][A-Za-z0-9_]*`), and a value that is not a
string or holds a CR, LF or NUL; the 400 names the key and never echoes the value.

Writes to one project are **serialised**, under one owner per project. Running CI jobs in parallel is the
normal use of a token, and a merge is a read, a change and a rename of the same file, so two overlapping
merges would each start from the old content and the last rename would drop the other one's keys.
`mergeEnvFile` queues per file. Every code path that writes a project's `.env` together with its
`project_env_vars` rows runs both writes as one step under `withProjectEnvLock(slug)`: the two variable
routes (`updateProjectEnvVars`, `updateFunctionSecrets` has its own queue on its own file), the provider
and MFA saves (`saveProvider`, `saveMfa`, including their undo), the Studio AI settings (`applyToStudio`),
deploy (`migrateProjectSmtp`, `markSecurityApplied`) and the storage backfill (gateway sync, adding the
storage service). The undo of a failed save (`undoEnvMerge`) reads, compares and writes inside the file's
queue, so a key another writer added meanwhile is not erased. The lock order is the project owner, then
the file queue, never the reverse; a saving flow takes the project's lifecycle slot before the owner. The
queue is in-process, which is how the panel runs. Keys named like built-in object properties
(`constructor`, `toString`) are ordinary variables; the merge looks keys up as own properties only.

A failed write answers 500 with a fixed text (`Could not write the project variables`, `Could not write the
function secrets`). The cause (a file error naming a path under the data directory, a database host) goes to
the server log only, so a machine caller is not told where the project lives.

**Where it is refused.** A project token is refused (403) by `resolvePlatformActor`, so it can never
satisfy `requirePlatformAccess` even when its creator is a system administrator. A platform token
(no `projectId`) is refused by the project routes: it is not given a second, wider way in. If a
`Bearer smbt_…` header is present it decides the request; an unusable token is never rescued by a
session cookie.

**Managing tokens.** `POST|GET /api/projects/<id>/tokens` and `DELETE /api/projects/<id>/tokens/<tokenId>`,
all gated by `project:update` in the project's organization (administrators and owners). The caller
is a panel session, or a platform API token acting as its creator. A platform token already requires
its creator to be a system administrator; on top of that the creator must hold `project:update` in
this project's organization as a **person**, so platform authority alone is not enough and a system
administrator who is in no organization cannot mint. A project token cannot mint, list or
revoke tokens (no self-renewing credentials). Minting needs the caller to hold every permission of
the requested scope. Expiry is mandatory (default 90 days, at most 365), the name is 1-80 printable
characters, unknown body fields are refused, and a project holds at most 50 live tokens. Revoking
sets `revokedAt` (the row stays for the audit trail) and is scoped by project, so a token id of
another project is a 404. The audit log records mint and revoke, and every deploy or variable write
made with a token carries the token id.

## Consequences

- A leaked pipeline token reaches one project's functions and variables and nothing else. It can
  still read that project's variables (which include its service-role key) when it has scope `write`;
  that is inherent to letting a pipeline set them, and the reason `read` exists without `env:read`.
- Pipeline tooling (a `supabase functions deploy` wrapper) is a follow-up; this ADR only adds the
  credential and the route acceptance.
- No RLS change: `api_tokens` is read by the panel's own role like before.
