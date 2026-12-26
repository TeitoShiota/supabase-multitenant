# Project backups, restore and retention

Self-hosting means owning the durability story. These are the primitives that make a
self-hosted stack safe to put real data in — and that the cloud → self-hosted migration
rides on.

## What is backed up

| Kind | Mechanism | Artifact |
| --- | --- | --- |
| `database` | `pg_dump -Fc` streamed out of the project's `<slug>-db` container | `<slug>_database_<stamp>.dump` |
| `storage` | `tar czf` of the project's storage volume | `<slug>_storage_<stamp>.tar.gz` |

Artifacts live in `<DATA_PATH>/backups/<slug>/` — deliberately **outside** `projects/`, so a
backup survives its project being deleted or re-provisioned. That is also what lets a dump be
restored into a *new* project.

Every artifact records its size and a sha256 in the panel database (`project_backups`).

### Dump scope

The default is the **whole database** (`pg_dump -Fc` as `supabase_admin`, owners and grants
kept): every schema the application created, `auth`, `storage`, `vault`, `cron` (pg_cron jobs),
extensions and the realtime publication. Two files sit next to the dump:

| File | Content |
| --- | --- |
| `<dump>.roles.sql` | `pg_dumpall --roles-only`: roles and password hashes (owner-only, mode 600) |
| `<dump>.sha256` | `sha256sum` lines for the dump and the roles file; written last, so its presence means the set is complete |

If the roles dump fails, the whole backup fails: a full backup without its roles is not one.

The old partial mode is still there: name `schemas` (or `"scope":"partial"`, which means
`public`, `auth`, `storage`) and you get the previous dump, without owners or grants and without
roles/manifest. `"scope":"full"` with `schemas` is refused rather than guessed at.

The panel's **restore** into a live project replays only application schemas plus `auth.users`/
`identities` and storage bucket/object rows; it skips extensions, event triggers, publications and
the platform-owned schemas (`cron`, `vault`, `realtime`, `graphql*`, `extensions`, ...), because the
target has its own.

**A restore is all-or-nothing.** One psql transaction does everything that changes the target: it
creates a bare `NOLOGIN` stub for each role named in the backup's roles file that the target lacks
(a `GRANT ... TO app_reader` in the dump needs the role to exist; roles are cluster-wide and a dump
never carries them), replaces the end users and storage rows, replays the dump, and sets default
privileges. If any step fails the whole transaction rolls back and the project is as it was
(before, the end users were wiped in a separate committed call and lost on every failed replay).
A replay that holds psql meta-commands (`\connect`, `\!`, ...) or more than one transaction is refused before anything runs: only `\restrict`/`\unrestrict` are let through. A backup without a roles file (an upload) that names a role the target lacks fails with the role's
name and "nothing was changed"; create the role and restore again.

**Privileges survive the panel restore.** A dump that carries ACL entries (the default full dump) is
rendered to SQL with its grants and revokes. The target's default privileges are saved by name,
cleared before the replay and put back afterwards only where the dump has none: the dump's own
`DEFAULT ACL` entries win for every schema the replay recreates. Both halves are needed: `--no-acl`
loses the grants on custom schemas (`authenticated` could no longer read them), and the target's
defaults would re-grant what the source had revoked (`anon` could execute a function, or read every
table created after the restore). A dump without ACL entries (older partial backups, uploads) keeps the
previous behaviour, where the target's default privileges grant `anon`/`authenticated`/`service_role`
on what it creates.

**File names are unique.** Two backups of one project in the same second no longer share a name:
the name is claimed with an exclusive create and the stamp moves on by a second when it is taken, so
a second backup can never truncate the first one's dump, roles file or manifest.

A disaster restore of a *whole database* (new server, empty database) is
`pg_restore` of the full dump after the roles file, into a database created by the superuser
(`pg_restore --clean --if-exists --exit-on-error -U supabase_admin -d <db>`).

**Vault secrets** are stored encrypted with a key that lives in the database container
(`pgsodium_root.key`), not in the dump. They restore as ciphertext and decrypt only on a server
with the same key. Back that key up separately if you use Vault.

**pg_cron** can only be created in the database named by `cron.database_name`; a restore target
must be started with that setting pointing at the restored database.

### Off-box copy

Set `BACKUP_OFFSITE_TARGET=rsync` (see `.env.example`) and every completed backup (database dumps, storage archives and uploaded dumps or archives) is also
copied to another host over SSH: a dump's roles file and manifest travel with it (dump and roles first, manifest last). Host keys are always
verified against the `known_hosts` file you name. The panel never passes `--delete`, `--inplace` or
`--partial`: rsync writes a hidden temp file and renames it when complete, so a half-copied file never
carries its final name on the target.

The copy runs **in the background**: the request or scheduler pass that took the backup does not wait
for it (an rsync can take an hour). The row's `error` column is the copy's state:

| `error` | meaning | retried |
|---|---|---|
| `null` | copied, or no target configured | no |
| `off-box copy pending` | a copy is owed (written in the same update that completes the row, so a restart mid-copy leaves it) | yes |
| `off-box copy failed: ...` | the last attempt failed; the detail is in the panel log, not the API | yes, backing off 15 min, 30 min, ... up to 6 h per backup |
| `off-box copy abandoned: ...` | can never be copied (local files gone, a name the target refuses) | no |

A failed copy never fails the backup: the row keeps `status=completed`. A backup that keeps failing
backs off instead of holding the head of the queue, so the ones behind it still get their turn. A
misconfigured target is reported on the row too, so it cannot pass unnoticed. New targets plug into
`TARGET_FACTORIES` in `src/lib/backup-target.ts`. Project slugs may start with `-` (the panel makes
those from names such as "Ørestad"): they are accepted, and no operand can be read as an option.

## Retention

Default policy: **keep the 7 most recent backups per kind**.

```ts
DEFAULT_RETENTION = { keep: 7 }            // optionally add maxAgeDays
```

Two rules, either of which prunes: the oldest beyond `keep` are removed, and (if
`maxAgeDays` is set) nothing older than that survives. Retention is applied immediately after
every backup, so a schedule cannot grow without bound.

## Taking a backup

```bash
# the caller must be able to access the project (owner, or org owner/member)
curl -b cookies.txt -X POST \
  https://<panel>/api/projects/<projectId>/backups \
  -H 'Content-Type: application/json' \
  -d '{"kind":"database"}'
```

`kind` is `database` or `storage`. Responses include the file name, size and sha256, plus how
many old backups retention pruned.

Other endpoints:

| Method + path | Purpose |
| --- | --- |
| `GET /api/projects/<id>/backups` | list backups + total footprint |
| `GET /api/projects/<id>/backups/<backupId>` | one backup |
| `DELETE /api/projects/<id>/backups/<backupId>` | remove artifact + record |
| `POST /api/projects/<id>/backups/<backupId>/restore` | restore (see below) |
| `POST /api/system/backups/run` | back up **all** active projects (cron entry point) |

## Restoring

```bash
# restore into a DIFFERENT (fresh) project — the migration path
curl -b cookies.txt -X POST \
  https://<panel>/api/projects/<sourceProjectId>/backups/<backupId>/restore \
  -H 'Content-Type: application/json' \
  -d '{"targetProjectId":"<freshProjectId>"}'
```

Guards (a rejected guard is a `409`, not a server error):

- the backup must be `completed`;
- the target project must be `active`;
- restoring over a target that already has tables in `public` requires `"overwrite": true`;
- a `storage` archive cannot be restored as a database.

Pass `"targetProjectId"` omitted to restore a project **into itself** (disaster recovery);
that needs `overwrite` once the project has data.

## Scheduling

`POST /api/system/backups/run` backs up every `active` project and applies retention. It
accepts either an authenticated panel session or a shared token for unattended callers:

```bash
# on the host, e.g. /etc/cron.d/supabase-multitenant-backups
0 3 * * *  curl -fsS -X POST -H "x-backup-token: $BACKUP_CRON_TOKEN" \
             https://<panel>/api/system/backups/run \
             -H 'Content-Type: application/json' -d '{"includeStorage":true}'
```

Set `BACKUP_CRON_TOKEN` in the panel's environment. Both the token and `includeStorage` are
opt-in — with neither set the endpoint requires a session and backs up databases only.

Failures are isolated per project: one broken project cannot stop the others, and the
response lists the outcome for each (`207` when any failed).

## Status and failure alerts

Every project shows the state of its last backup: the Overview tile, the project list of its
organization (for roles that hold `backup:read`) and the `status` field of
`GET /api/projects/{id}/backups` and `GET /api/platform/projects/{id}/backups`.
`GET /api/platform/backups/status` lists all projects for a monitor.

| State | Meaning |
| --- | --- |
| `ok` | The newest backup completed, and it is not older than twice the schedule interval. |
| `running` | A backup is in progress (or the very first one has not finished yet). |
| `stale` | Nothing completed within twice `BACKUP_INTERVAL_HOURS` (default 24). |
| `failed` | The newest attempt failed, or a running one never finished (killed dump, restarted panel). |
| `offsite_failed` | The dump is fine but its off-box copy failed or was abandoned. |
| `none` | No backup exists yet. |

A project's health is the worst of its database and storage backups. Storage archives are optional,
so they can fail but never make a project `stale`. The error text shown is one scrubbed line (URL
credentials, `password=`/`token=` style values, bearer tokens and JWTs are masked, and absolute host
paths become `<path>`); file names are never part of a status. The whole text is scrubbed before it
is cut, both when it is stored and when it is shown, and the end of a long error is the part that is kept.

Alerts are off until a channel is set, all through the panel's environment:

| Variable | Effect |
| --- | --- |
| `BACKUP_ALERT_WEBHOOK_URL` | `https` URL that receives one POST per pass with every new problem. Redirects are not followed. The URL may hold a key: it is never logged or returned. |
| `BACKUP_ALERT_WEBHOOK_FORMAT` | `json` (default: `{event, total, alerts[], truncated}`) or `text` (`{"text": "..."}`, accepted by Slack-compatible incoming webhooks such as Mattermost's). |
| `BACKUP_ALERT_EMAIL_TO` | Comma separated addresses (max 10), sent through the platform SMTP account (`PLATFORM_SMTP_*`), one message each. |
| `BACKUP_ALERT_REPEAT_HOURS` | How long before the same unresolved problem is announced again (default 24). |

What is announced: a failed backup, a failed off-box copy, `stale` (no backup completed in the
window: the scheduler stopped, or every attempt dies before it records anything, such as an
unwritable backup directory or an unreachable database), and an active project older than that window
that has no database backup at all. A new backup whose off-box copy is still `pending` does not end
an earlier off-box failure; only a copy that succeeded does.

Problems are looked for on their own timer (every `BACKUP_CHECK_MINUTES`), not after the backups, so a
dump that hangs (for example behind a lock a tenant holds) does not silence the alerts about it. The timer starts
with the panel, also with `BACKUP_SCHEDULER_DISABLED=1`: if the host cron that drives the backups stops, stale
and missing backups are still announced. It starts once per process, even when the scheduler is on as well. The
run endpoint starts its alert pass before the backup loop and runs another after it.

A problem is announced once, then again every `BACKUP_ALERT_REPEAT_HOURS` while it lasts. A message
that could not be delivered is not counted as sent: the next pass (scheduler tick or
`POST /api/system/backups/run`) tries again. A problem that clears and returns is announced at once.
A broken channel (bad URL, no SMTP account) disables only itself and is logged once at start.
What was announced is remembered in memory, once per process, and kept while a retry of that backup is running: a retry in flight is neither a new problem nor a recovery (the scheduler and the run endpoint
share it); a panel restart may repeat a message about a problem that is still there.

`POST /api/platform/backups/alert-test` (platform administrator, `admin` scope, one call per 30
seconds) sends a synthetic message through the configured channels and answers with each channel's
outcome, so the wiring can be proven before a backup fails.

## Restore drill — executed 2026-09-10

Per the ticket, the restore was not assumed but **executed once end to end**, against a
running deployment.

| Step | Result |
| --- | --- |
| Seed the source database | `drill_items`, 250 rows, index, jsonb payload — fingerprint `edf23aa1a1f55c1229550fa3f644e26c` |
| Back up via the API | `playgroundsb1-1788963289601_database_20260910T144247Z.dump`, 6 037 bytes, sha256 recorded |
| Provision a **fresh** project | `drill-restore-164259-1789051379623` — 11 containers, all healthy, all slug-namespaced |
| Confirm the target is empty | `public` tables: **0** |
| Restore via the API | HTTP 200, `tables now: 1`, `restoreCount` incremented, `lastRestoredAt` stamped |
| Verify the data | target fingerprint `edf23aa1a1f55c1229550fa3f644e26c` — **identical**; 250 rows |
| Verify schema objects | `drill_items_label_idx` present |
| Verify sequence state | next insert returned id **251** (not 1) — sequence values survived the restore |

The same run proved two projects can run side by side, which is the precondition for the
migration dry run (#99).

Storage was verified separately: an object placed in the source volume
(`drill-bucket/probe.txt` → `hello-from-drill`) came back out of the archive
`playgroundsb1-…_storage_…tar.gz` byte-identical.

## Not covered yet

- **Point-in-time recovery (WAL archiving)** — the ticket's original phrasing mentioned
  `wal-g`. What is implemented today is scheduled **logical** dumps with retention. Logical
  dumps give restore-to-a-point-in-the-past only at backup granularity; sub-second PITR needs
  continuous WAL archiving, which is a separate piece of work.
- **Off-host copies** — backups currently live on the same machine as the stack.
- **Encryption at rest** for backup artifacts.
- **Restoring a `storage` archive** back into a project (only backup is implemented so far).
