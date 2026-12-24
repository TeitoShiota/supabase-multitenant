# AIL preview harness

One command brings up a working preview of the current checkout on a workstation: the panel image
built from `HEAD`, a control-plane Postgres, and a Caddy HTTPS front that mimics production
routing. Agents and people use this instead of a hand-made setup. AIL-only; not for upstream.

```bash
scripts/ail-preview/preview.sh up              # build + start
scripts/ail-preview/preview.sh smoke           # end-to-end check, exit 1 on failure
scripts/ail-preview/preview.sh down            # stop everything, keep data
scripts/ail-preview/preview.sh down --purge    # remove data, volumes, tenant stacks, image
scripts/ail-preview/preview.sh status
bash scripts/ail-preview/selftest.sh           # unit tests for lib.sh, no Docker
bash scripts/ail-preview/selftest-cli.sh       # preview.sh against a stub docker, no daemon
```

`up`, `smoke` and `down` take the preview lock `/home/lasse/.hermes/smt-preview.lock` themselves
(one container preview at a time on the host; disk is limited), waiting up to
`SMT_AIL_LOCK_WAIT` seconds for another preview to finish. Running them under
`flock /home/lasse/.hermes/smt-preview.lock ...` also works: the script re-locks the descriptor
it inherits instead of deadlocking.

## What `up` does

1. Data dir `SMT_AIL_DATA` (default `~/.local/share/smt-ail-preview`), resolved to its canonical
   path (`realpath`: no `//`, `/.`, `..` or symlinks) and limited to `A-Za-z0-9._-/`. `up` creates
   it and drops the marker `.smt-ail-preview` in it, or stamps an existing EMPTY dir. A non-empty dir
   without the marker is refused, so `down --purge` only ever deletes a directory this script made.
2. Secrets (`POSTGRES_PASSWORD`, `NEXTAUTH_SECRET`, `SMOKE_PASSWORD`) are generated once into
   `<data>/.env`, mode 0600 from the first byte, and never printed.
3. `<data>/core` is seeded from `supabase/supabase` at `SUPABASE_CORE_REF`
   (default release tag `self-hosted/v0.8.7` = `9a003b4ac084`, 2026-12-21), sparse `docker/` only,
   into a temp dir that is renamed into place only when complete (an interrupted seed leaves no
   half-made core; one left by an older version is refused with a pointer to `down --purge`),
   and the resolved commit is passed to the panel as its `SUPABASE_CORE_REF`. Its `docker/` tree
   is identical to the panel's own pin (`DEFAULT_CORE_REF` in `src/lib/core-seed.ts`,
   `cb36bb53949a`); `selftest.sh` fails when that pin moves so both get bumped together.
4. Every literal `image:` in `<data>/core/docker/docker-compose.yml` is pulled up front, so
   enabling a service group never runs into the panel's 120 s `compose up` timeout.
5. `up` refuses a working tree with uncommitted changes (tracked or untracked), before it looks at
   the image cache: the preview runs the image of `HEAD`, so local edits would silently not be in
   it. The panel image `ail/supabase-multitenant:<12-char HEAD sha>` is built by
   `scripts/ail-build-image.sh` (git archive of HEAD), run inside the checkout that holds
   `preview.sh`. The caller's working directory does not matter: calling the script by absolute
   path from `/` or from another checkout still previews this checkout. Git's repository env vars
   (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, ...; git exports them to hooks) are cleared at
   start, so they cannot point the build, the dirty check or the core seed at another repository.
   If `git status` itself fails (e.g. a corrupt index), `up` refuses rather than assume a clean
   tree. An existing tag is
   reused; `SMT_AIL_REBUILD=1` forces a rebuild. Every image an `up` started
   is appended to `<data>/images`, so `down --purge` can remove all of them.
6. Compose project `smt-ail` (`compose.yml`): `db`, `panel` on `127.0.0.1:3100`, `proxy` on
   `127.0.0.1:3543`. It does not collide with the live preview (`smt-preview`, 3000/3443). Every
   container, volume and network carries the label `ail.smt-preview.data=<data dir>`; `up`, `smoke`
   and `down` refuse when an `smt-ail` object on the host belongs to a different data dir.

Open `https://panel.127-0-0-1.sslip.io:3543` (from another machine:
`ssh -N -L 3543:127.0.0.1:3543 ail-ws-lasse`) and accept the self-signed cert once per host.

## Why it is built this way

- **HTTPS even locally.** The image runs `NODE_ENV=production`, so the session cookie is `Secure`;
  over plain http the browser drops it and login loops. `NEXTAUTH_URL`/`APP_URL` are the https URL.
- **Studio host.** Studio lives on `<slug>-studio.<base>`. In production Traefik injects
  `x-studio-gateway: /gateway/studio/<slug>` and the panel middleware rewrites on it; the
  `Caddyfile` wildcard site does the same.
- **Same data path inside and outside.** The panel drives the host Docker through `docker.sock`,
  so bind paths in a tenant compose resolve on the host. `DATA_PATH` is the absolute host path,
  mounted at that same path; a mismatch makes Docker create empty root-owned dirs and DB init fails.
- **No shared gateway.** `smbt-shared-gateway` (Envoy) is not started; `up` refuses if one
  exists, because the panel would rewrite and restart it. Tenant API hosts are therefore not
  routed in the preview; the panel, Studio and the tenant containers are.
- Backup scheduler and idle reaper are off.

## `smoke`

Health (`/api/health` on 3100, login page over https), register the first user via
`/api/auth/register` (skipped when registration is already closed from an earlier run), sign in
through Auth.js credentials, create and deploy a project, enable every service group the panel
lists (including storage), wait for all project containers to be running and healthy, then check
that the Studio host answers `307` to `/auth/login` without a session.

Smoke projects are named `ail-preview-smoke`. A green `smoke` deletes its project through
`DELETE /api/projects/<id>` and checks that no container, volume or network of it is left, so
repeated runs do not pile up tenant stacks. A failed `smoke` keeps its project for debugging
(`SMT_AIL_SMOKE_KEEP=1` keeps it on success too); the next `smoke` deletes every project named
`ail-preview-smoke` with a `ail-preview-smoke-<number>` slug before it creates its own, and never
touches any other project.

## `down` and `down --purge`

Before the first docker call, `down` checks that every `smt-ail` object belongs to this data dir
and that the data dir (if it exists) passes the purge rules below; otherwise it stops and touches
nothing. Plain `down` stops the control plane and the tenant stacks. `--purge` also removes the
`smt-ail` containers, volumes and network; every tenant stack: containers, volumes, networks; the
data dir (as root in a throwaway container, since tenant bind mounts are root-owned); and every
panel image listed in `<data>/images` or run by this data dir's panel container (only
`ail/supabase-multitenant:<12 hex>` tags; `SMT_AIL_KEEP_IMAGE=1` keeps them).

If the data dir was deleted by hand, `down` still looks for tenant stacks working under
`<data>/projects/`. When an `smt-ail` object still carries this data dir's label, they are this
preview's and get stopped/removed as usual. Otherwise nothing proves they are, so `down` names
them, prints how to remove them by hand, touches nothing and exits non-zero.

A tenant stack is a compose project whose containers all have their
`com.docker.compose.project.working_dir` under `<data>/projects/`, or a folder there with no
container elsewhere. A project with any container working elsewhere belongs to another stack and
is never touched, even if a folder of that name exists.

Purge rules: canonical absolute path, a regular-file marker, not `/`, not `$HOME` or a parent of
it, nothing under an `smt-run` dir (the hand-made live preview).

An `smt-ail` object without the `ail.smt-preview.data` label (left by an older harness version)
also makes `up`/`smoke`/`down` refuse. Check it with `docker ps -a --filter
label=com.docker.compose.project=smt-ail` and remove it by hand.

## Variables

| Variable | Default |
| --- | --- |
| `SMT_AIL_DATA` | `~/.local/share/smt-ail-preview` |
| `SUPABASE_CORE_REF` | `self-hosted/v0.8.7` (tag, branch or full 40-char sha) |
| `SUPABASE_CORE_REPO_URL` | `https://github.com/supabase/supabase` (https URL or absolute path) |
| `SMT_AIL_BASE_DOMAIN` | `127-0-0-1.sslip.io` (lowercase DNS name) |
| `SMT_AIL_REBUILD` / `SMT_AIL_KEEP_IMAGE` / `SMT_AIL_SMOKE_KEEP` | `0` |
| `SMT_AIL_LOCK` | `/home/lasse/.hermes/smt-preview.lock` |
| `SMT_AIL_LOCK_WAIT` | `1800` seconds |
| `SMT_AIL_HEALTH_WAIT` | `180` seconds for the panel to answer after `compose up` |

Every value is validated before first use; anything else (newlines, `:`, a leading `-`, ...) is
refused. Changing `SUPABASE_CORE_REF` on an existing preview needs `down --purge` first.
