#!/usr/bin/env bash
# SC2319: `$([ cond ]; echo $?)` deliberately turns a condition into the 0/1 that check() takes.
# SC1090: the secrets file is sourced from a runtime path. SC2317: shell-guard fallback.
# shellcheck disable=SC2319,SC1090,SC2317
# AIL preview harness for supabase-multitenant: build the current checkout, run it behind HTTPS,
# smoke-test it, tear it down. See README.md next to this file.
#
#   scripts/ail-preview/preview.sh up        # takes the lock itself (waits up to SMT_AIL_LOCK_WAIT s)
#   scripts/ail-preview/preview.sh smoke
#   scripts/ail-preview/preview.sh down [--purge]
#   scripts/ail-preview/preview.sh status
# `flock /home/lasse/.hermes/smt-preview.lock scripts/ail-preview/preview.sh ...` also works: the
# script re-locks the descriptor it inherits instead of deadlocking on it.
#
# Shell guard: bash script. Started by zsh/sh it re-runs itself under bash; sourced it refuses.
if [ -n "${ZSH_VERSION:-}" ]; then
  case "${ZSH_EVAL_CONTEXT:-}" in *:file*) echo "don't source this; run it: bash $0" >&2; return 1 ;; esac
elif [ -n "${BASH_VERSION:-}" ]; then
  if [ "${BASH_SOURCE[0]}" != "$0" ]; then echo "don't source this; run it: bash ${BASH_SOURCE[0]}" >&2; return 1; fi
fi
if [ -z "${BASH_VERSION:-}" ]; then
  case "$0" in
    *.sh) exec bash "$0" "$@" ;;
    *) echo "don't source this; run it with bash: bash <path to the script>" >&2; return 1 2>/dev/null || exit 1 ;;
  esac
fi
set -euo pipefail
shopt -s inherit_errexit

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
. "$HERE/lib.sh"

log() { printf '[ail-preview] %s\n' "$*" >&2; }
die() { printf '[ail-preview] ERROR: %s\n' "$*" >&2; exit 1; }

# Before the first git call: an inherited GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE (git exports them to
# hooks) would otherwise point REPO, the dirty check and the build at another repository.
clear_git_env
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
LOCK=${SMT_AIL_LOCK:-/home/lasse/.hermes/smt-preview.lock}
LOCK_WAIT=${SMT_AIL_LOCK_WAIT:-1800}
# Every input is validated before first use: it ends up in state.env, compose interpolation, the
# Caddyfile env, git command lines and `rm -rf` targets.
DATA=$(resolve_data_dir "${SMT_AIL_DATA:-$HOME/.local/share/smt-ail-preview}") || die "bad SMT_AIL_DATA"
BASE_DOMAIN=${SMT_AIL_BASE_DOMAIN:-127-0-0-1.sslip.io}
valid_base_domain "$BASE_DOMAIN" || die "SMT_AIL_BASE_DOMAIN must be a lowercase DNS name: '$BASE_DOMAIN'"
CORE_REF=${SUPABASE_CORE_REF:-$SMT_AIL_DEFAULT_CORE_REF}
valid_core_ref "$CORE_REF" || die "SUPABASE_CORE_REF must be a git tag/branch name or a full sha: '$CORE_REF'"
CORE_REPO=${SUPABASE_CORE_REPO_URL:-https://github.com/supabase/supabase}
valid_repo_url "$CORE_REPO" || die "SUPABASE_CORE_REPO_URL must be an https URL or an absolute path"
[[ $LOCK_WAIT =~ ^[0-9]{1,6}$ ]] || die "SMT_AIL_LOCK_WAIT must be a number of seconds"
HEALTH_WAIT=${SMT_AIL_HEALTH_WAIT:-180}
[[ $HEALTH_WAIT =~ ^[0-9]{1,5}$ ]] || die "SMT_AIL_HEALTH_WAIT must be a number of seconds"
PANEL_HOST="panel.$BASE_DOMAIN"
HTTPS_PORT=3543
PANEL_PORT=3100
SMOKE_EMAIL=${SMT_AIL_SMOKE_EMAIL:-smoke@smt-ail.test}

SECRETS="$DATA/.env"
STATE="$DATA/state.env"
IMAGES="$DATA/images"

lock() {
  # One container-starting preview at a time on this host (disk is limited). The script holds the
  # lock itself, so a bare call serialises too; under `flock LOCK preview.sh` it reuses that lock.
  take_lock "$LOCK" "$LOCK_WAIT" || die "could not get the preview lock $LOCK"
}

control_plane_owners() {
  # "<name>\t<data dir label>" of every smt-ail container, volume and network on the host.
  local f="label=com.docker.compose.project=$SMT_AIL_PROJECT" t='{{.Label "ail.smt-preview.data"}}'
  docker ps -a --filter "$f" --format "{{.Names}}	$t"
  docker volume ls --filter "$f" --format "{{.Name}}	$t"
  docker network ls --filter "$f" --format "{{.Name}}	$t"
}

control_plane_is_ours_or_die() {
  # The smt-ail control plane on this host must belong to this data dir (or not exist), so a run
  # with another SMT_AIL_DATA never takes over or tears down a running instance.
  local owners foreign
  owners=$(control_plane_owners) || die "cannot list docker objects (is docker running?)"
  foreign=$(foreign_owners "$DATA" <<<"$owners")
  [ -z "$foreign" ] || die "the $SMT_AIL_PROJECT control plane on this host belongs to another data dir ($(tr '\n' ' ' <<<"$foreign")); use that SMT_AIL_DATA"
}

control_plane_has_owner() { # does any smt-ail object carry the label of <data dir>?
  local owners
  owners=$(control_plane_owners) || die "cannot list docker objects (is docker running?)"
  awk -F'\t' -v d="$1" '$2 == d {found=1} END {exit !found}' <<<"$owners"
}

own_data_dir_or_die() {
  local why
  why=$(check_purge_target "$DATA") || die "not acting on $DATA: $why"
  control_plane_is_ours_or_die
}

secrets_shape_ok() {
  # The secrets file is sourced; only accept exactly what ensure_secrets writes.
  [ -f "$SECRETS" ] && [ ! -L "$SECRETS" ] \
    && [ "$(grep -c '' "$SECRETS")" = 3 ] \
    && [ "$(grep -cE '^(POSTGRES_PASSWORD|NEXTAUTH_SECRET|SMOKE_PASSWORD)=[0-9a-f]{48}$' "$SECRETS")" = 3 ]
}

compose() {
  # The validated values win over anything in the env files (shell env beats --env-file).
  SMT_AIL_DATA=$DATA SMT_AIL_BASE_DOMAIN=$BASE_DOMAIN \
    docker compose -p "$SMT_AIL_PROJECT" -f "$HERE/compose.yml" \
    --env-file "$STATE" --env-file "$SECRETS" "$@"
}

state_get() { # state_get KEY -> value from state.env (non-secret)
  [ -f "$STATE" ] || return 0
  sed -n "s/^$1=//p" "$STATE" | tail -n1
}

write_state() {
  local image=$1 core_commit=$2
  local tmp
  tmp=$(mktemp "$DATA/.state.XXXXXX")
  {
    printf 'SMT_AIL_DATA=%s\n' "$DATA"
    printf 'SMT_AIL_BASE_DOMAIN=%s\n' "$BASE_DOMAIN"
    printf 'SMT_AIL_PANEL_IMAGE=%s\n' "$image"
    printf 'SMT_AIL_CORE_REF=%s\n' "$CORE_REF"
    printf 'SMT_AIL_CORE_COMMIT=%s\n' "$core_commit"
  } >"$tmp"
  mv "$tmp" "$STATE"
  # Every image an `up` started, so `down --purge` removes all of them, not only the last one.
  [ ! -L "$IMAGES" ] || die "$IMAGES is a symlink"
  printf '%s\n' "$image" >>"$IMAGES"
}

# Panel images to remove on purge: the current one plus every one listed in <data>/images, limited
# to the tags `up` builds (a hand-edited list cannot name any other image), de-duplicated.
harness_images() {
  { state_get SMT_AIL_PANEL_IMAGE; [ ! -f "$IMAGES" ] || [ -L "$IMAGES" ] || cat -- "$IMAGES"; } \
    | grep -xE 'ail/supabase-multitenant:[0-9a-f]{12}' | awk '!seen[$0]++' || true
}

ensure_secrets() {
  # Generated once per preview instance (the Postgres volume is initialised with them), 0600 from
  # the first byte, never printed. Regenerated after `down --purge`.
  if [ -f "$SECRETS" ]; then
    chmod 600 "$SECRETS"
    return 0
  fi
  log "generating secrets into $SECRETS (0600, not printed)"
  (
    umask 077
    tmp=$(mktemp "$DATA/.env.XXXXXX")
    for key in POSTGRES_PASSWORD NEXTAUTH_SECRET SMOKE_PASSWORD; do
      printf '%s=%s\n' "$key" "$(openssl rand -hex 24)"
    done >"$tmp"
    mv "$tmp" "$SECRETS"
  )
  [ "$(grep -c '^[A-Z_]*=[0-9a-f]\{48\}$' "$SECRETS")" = 3 ] || die "secret file has an unexpected shape"
}

seed_core_pinned() {
  # <data>/core at the pinned supabase/supabase ref, only the docker/ tree the panel reads.
  seed_core "$DATA/core" "$CORE_REPO" "$CORE_REF" || die "core seed failed (see above)"
}

prepull() {
  local file="$DATA/core/docker/docker-compose.yml" image n=0
  while IFS= read -r image; do
    n=$((n + 1))
    if docker image inspect "$image" >/dev/null 2>&1; then
      log "image present: $image"
    else
      log "pulling $image"
      docker pull -q "$image" >/dev/null
    fi
  done < <(compose_images "$file")
  [ "$n" -gt 0 ] || die "no images found in $file"
  log "$n core images ready"
}

build_image() {
  local sha image
  sha=$(git -C "$REPO" rev-parse --short=12 HEAD)
  image=$(panel_image_for "$sha")
  if docker image inspect "$image" >/dev/null 2>&1 && [ "${SMT_AIL_REBUILD:-0}" != 1 ]; then
    log "image $image exists (SMT_AIL_REBUILD=1 to rebuild)"
  else
    # The fork's one build path: git archive of a clean HEAD, tagged with its sha (it refuses a
    # dirty tree, so the tag always names exactly what is in the image).
    log "building $image from HEAD with scripts/ail-build-image.sh"
    # ail-build-image.sh resolves the repo from its cwd: run it inside $REPO, so an absolute-path
    # call from anywhere (another checkout included) builds this checkout, the one checked above.
    image=$(cd "$REPO" && "$REPO/scripts/ail-build-image.sh" HEAD | tail -n1) || die "image build failed"
    [ "$image" = "$(panel_image_for "$sha")" ] || die "build script returned unexpected tag '$image'"
  fi
  printf '%s\n' "$image"
}

https_status() { # https_status <host> <path> -> "<code> <redirect_url>"
  curl -sk -o /dev/null --max-time 20 --resolve "$1:$HTTPS_PORT:127.0.0.1" \
    -w '%{http_code} %{redirect_url}' "https://$1:$HTTPS_PORT$2" || true
}

wait_healthy() {
  local i
  for i in $(seq 1 $(((HEALTH_WAIT + 1) / 2))); do
    if curl -sf --max-time 5 "http://127.0.0.1:$PANEL_PORT/api/health" >/dev/null 2>&1 \
      && [ "$(https_status "$PANEL_HOST" /auth/login | cut -d' ' -f1)" = 200 ]; then
      return 0
    fi
    sleep 2
  done
  return 1
}

cmd_up() {
  lock
  # The image is tagged with HEAD and reused when it exists, so uncommitted changes would silently
  # not be in the preview. Same rule as scripts/ail-build-image.sh, but checked before the cache.
  # A failing `git status` (corrupt or foreign index, ...) must refuse, not count as clean: its
  # empty output would otherwise let a stale HEAD image through.
  local st
  st=$(git -C "$REPO" status --porcelain --untracked-files=all) \
    || die "git status failed in $REPO; cannot tell whether the working tree is clean"
  if [ -n "$st" ]; then
    git -C "$REPO" status --short >&2
    die "the working tree has uncommitted changes; commit first (the preview runs the image of HEAD)"
  fi
  # Checked before anything is created, so a broken checkout fails before seeding and pulling.
  [ -x "$REPO/scripts/ail-build-image.sh" ] || die "$REPO/scripts/ail-build-image.sh is missing or not executable"
  if docker inspect smbt-shared-gateway >/dev/null 2>&1; then
    # The panel rewrites and restarts this fixed-name container on every project change.
    die "a container named smbt-shared-gateway exists on this host; the preview panel would take it over"
  fi
  control_plane_is_ours_or_die
  # Creates the dir with the marker, or stamps an empty one; refuses a non-empty dir it did not
  # make, so `down --purge` can never delete someone else's directory.
  claim_data_dir "$DATA" || die "refusing SMT_AIL_DATA=$DATA"
  secrets_shape_ok || [ ! -e "$SECRETS" ] || die "$SECRETS does not have the shape up writes; remove it or use a new SMT_AIL_DATA"
  ensure_secrets
  local core_commit image
  core_commit=$(seed_core_pinned)
  [[ $core_commit =~ ^[0-9a-f]{40}$ ]] || die "core seed returned no commit"
  prepull
  image=$(build_image)
  write_state "$image" "$core_commit"
  compose up -d --pull missing
  log "waiting for the panel (http 127.0.0.1:$PANEL_PORT, https $PANEL_HOST:$HTTPS_PORT)"
  wait_healthy || { compose ps; die "panel did not become healthy; see: docker logs ${SMT_AIL_PROJECT}-panel-1"; }
  log "up: https://$PANEL_HOST:$HTTPS_PORT  image=$image  core=$CORE_REF@${core_commit:0:12}  data=$DATA"
}

# --- smoke ---------------------------------------------------------------------------------------

SMOKE_FAIL=0
check() { # check <name> <ok:0|1> [detail]
  if [ "$2" = 0 ]; then printf 'PASS  %s%s\n' "$1" "${3:+ ($3)}"; else printf 'FAIL  %s%s\n' "$1" "${3:+ ($3)}"; SMOKE_FAIL=1; fi
}
# The name every smoke project gets; the panel derives the slug "<name>-<timestamp>" from it.
SMOKE_PROJECT=ail-preview-smoke

# delete_smoke_project <id> <slug> <check name>: DELETE through the panel API (needs the session
# set up by cmd_smoke: C, base, work), then check that no container, volume or network is left.
delete_smoke_project() {
  local id=$1 slug=$2 name=$3 code left
  [[ $id =~ ^[A-Za-z0-9_-]{1,64}$ ]] && [[ $slug =~ $SMT_AIL_TENANT_RE ]] \
    || { check "$name" 1 "unexpected id/slug"; return 0; }
  code=$("${C[@]}" --max-time 300 -o "$work/body" -w '%{http_code}' -X DELETE "$base/api/projects/$id")
  left=$( {
    docker ps -aq --filter "label=com.docker.compose.project=$slug"
    docker volume ls -q --filter "label=com.docker.compose.project=$slug"
    docker network ls -q --filter "label=com.docker.compose.project=$slug"
  } | wc -l)
  check "$name" "$([ "$code" = 200 ] && [ "$left" = 0 ]; echo $?)" \
    "HTTP $code, $left docker objects left $(jq -r '.error // empty' "$work/body" 2>/dev/null | head -c 200)"
}

cmd_smoke() {
  lock
  own_data_dir_or_die
  secrets_shape_ok || die "$SECRETS does not have the shape up writes; not sourcing it"
  [ -f "$STATE" ] || die "no preview at $DATA; run 'up' first"
  local base="https://$PANEL_HOST:$HTTPS_PORT" work jar out code
  work=$(mktemp -d "$DATA/.smoke.XXXXXX")
  chmod 700 "$work"
  jar="$work/cookies"
  # shellcheck disable=SC2064
  trap "rm -f '$jar' '$work/body'; rmdir '$work' 2>/dev/null || true" EXIT
  # curl failures (timeouts) must reach the checks as HTTP 000, not abort the script under set -e.
  curlx() { curl "$@" || true; }
  local -a C=(curlx -sk --max-time 30 --resolve "$PANEL_HOST:$HTTPS_PORT:127.0.0.1" -b "$jar" -c "$jar")

  # 1. health
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$PANEL_PORT/api/health" || true)
  check "health 127.0.0.1:$PANEL_PORT/api/health" "$([ "$code" = 200 ]; echo $?)" "HTTP $code"
  code=$(https_status "$PANEL_HOST" /auth/login | cut -d' ' -f1)
  check "https login page $PANEL_HOST:$HTTPS_PORT" "$([ "$code" = 200 ]; echo $?)" "HTTP $code"
  [ "$SMOKE_FAIL" = 0 ] || exit 1

  # 2. first user (values travel via env + stdin, never argv). On a fresh preview registration is
  #    open and the smoke user becomes the owner; on a re-run it is closed and sign-in proves the
  #    user from the earlier run still exists.
  local open
  open=$("${C[@]}" "$base/api/auth/registration-status" | jq -r '.registrationOpen | tostring' 2>/dev/null || true)
  if [ "$open" = false ]; then
    check "register first user via API" 0 "registration closed: smoke user exists from an earlier run"
  else
    code=$(set -a; . "$SECRETS"; set +a; SMOKE_EMAIL=$SMOKE_EMAIL \
      jq -n '{email: env.SMOKE_EMAIL, password: env.SMOKE_PASSWORD, name: "Smoke Test"}' \
      | "${C[@]}" -o "$work/body" -w '%{http_code}' -H 'content-type: application/json' --data-binary @- "$base/api/auth/register")
    check "register first user via API" "$([ "$code" = 200 ] && jq -e '.user.role == "owner"' "$work/body" >/dev/null 2>&1; echo $?)" \
      "HTTP $code $(jq -r '.error // .user.role // empty' "$work/body" 2>/dev/null)"
  fi

  # 3. sign in through Auth.js credentials (csrf token + form post); expect the session cookie.
  local csrf
  csrf=$("${C[@]}" "$base/api/auth/csrf" | jq -r '.csrfToken // empty' 2>/dev/null || true)
  code=$(set -a; . "$SECRETS"; set +a; SMOKE_EMAIL=$SMOKE_EMAIL CSRF=$csrf CB="$base/dashboard" \
    jq -rn '"csrfToken=\(env.CSRF|@uri)&email=\(env.SMOKE_EMAIL|@uri)&password=\(env.SMOKE_PASSWORD|@uri)&callbackUrl=\(env.CB|@uri)"' \
    | "${C[@]}" -o /dev/null -w '%{http_code}' -H 'content-type: application/x-www-form-urlencoded' --data-binary @- \
      "$base/api/auth/callback/credentials")
  local rc=0; grep -q $'\tsmbt-session\t' "$jar" 2>/dev/null || rc=$?
  check "sign in (session cookie set)" "$rc" "HTTP $code"
  [ "$SMOKE_FAIL" = 0 ] || exit 1

  # 4. create + deploy a project. A smoke project left by an earlier run (failed, or kept with
  #    SMT_AIL_SMOKE_KEEP=1) is deleted first, so repeated smokes never pile up tenant stacks. Only
  #    projects with the smoke's own name and slug shape are touched, never a user's project.
  local old_ids old id slug
  old_ids=$("${C[@]}" "$base/api/projects" | jq -r --arg n "$SMOKE_PROJECT" \
    '.projects[]? | select(.name == $n and (.slug | test("^" + $n + "-[0-9]+$"))) | "\(.id)\t\(.slug)"' 2>/dev/null || true)
  while IFS=$'\t' read -r old slug; do
    [ -n "$old" ] || continue
    delete_smoke_project "$old" "$slug" "delete leftover smoke project $slug"
  done <<<"$old_ids"
  [ "$SMOKE_FAIL" = 0 ] || exit 1
  code=$(jq -n --arg n "$SMOKE_PROJECT" '{name: $n, description: "ail-preview smoke test"}' \
    | "${C[@]}" --max-time 120 -o "$work/body" -w '%{http_code}' -H 'content-type: application/json' --data-binary @- "$base/api/projects")
  id=$(jq -r '.project.id // empty' "$work/body" 2>/dev/null || true)
  slug=$(jq -r '.project.slug // empty' "$work/body" 2>/dev/null || true)
  check "create project" "$([ "$code" = 200 ] && [ -n "$id" ]; echo $?)" "HTTP $code ${slug:-$(jq -r '.error // empty' "$work/body" 2>/dev/null)}"
  [ "$SMOKE_FAIL" = 0 ] || exit 1

  code=$("${C[@]}" --max-time 900 -o "$work/body" -w '%{http_code}' -X POST "$base/api/projects/$id/deploy")
  check "deploy project $slug" "$([ "$code" = 200 ]; echo $?)" "HTTP $code $(jq -r '.error // empty' "$work/body" 2>/dev/null | head -c 300)"
  [ "$SMOKE_FAIL" = 0 ] || exit 1

  # 5. enable every service group the panel offers (incl. storage)
  local groups
  groups=$("${C[@]}" "$base/api/projects/$id/services" | jq -c '[.groups[].name]' 2>/dev/null || true)
  check "list service groups" "$([ -n "$groups" ] && [ "$groups" != '[]' ]; echo $?)" "${groups:-none}"
  [ "$SMOKE_FAIL" = 0 ] || exit 1
  log "enabling groups $groups"
  code=$(jq -n --argjson g "$groups" '{groups: $g}' \
    | "${C[@]}" --max-time 900 -o "$work/body" -w '%{http_code}' -H 'content-type: application/json' --data-binary @- "$base/api/projects/$id/services")
  check "enable all services $groups" "$([ "$code" = 200 ] && jq -e '.success == true' "$work/body" >/dev/null 2>&1; echo $?)" \
    "HTTP $code started=$(jq -c '.started // .error // empty' "$work/body" 2>/dev/null | head -c 300)"
  jq -e '.started | index("storage")' "$work/body" >/dev/null 2>&1 && rc=0 || rc=$?
  check "storage started" "$rc"

  # every service container of the project running (healthy where it has a healthcheck)
  local bad="" i
  for i in $(seq 1 60); do
    bad=$(docker ps -aq --filter "label=com.docker.compose.project=$slug" \
      | xargs -r docker inspect --format '{{.Name}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
      | unhealthy_containers || true)
    case "$bad" in *:starting*) sleep 5 ;; *) break ;; esac
  done
  bad=$(printf '%s' "$bad" | tr '\n' ' ')
  local n
  n=$(docker ps --filter "label=com.docker.compose.project=$slug" -q | wc -l)
  check "project containers running+healthy ($n)" "$([ -z "$bad" ] && [ "$n" -gt 0 ]; echo $?)" "${bad:-ok}"
  grep -q -- '-storage$' <<<"$(docker ps --filter "label=com.docker.compose.project=$slug" --format '{{.Names}}')" && rc=0 || rc=$?
  check "storage container running" "$rc"

  # 6. Studio host without a session: 307 to the panel login
  local studio res
  studio=$(studio_host_for "$slug" "$BASE_DOMAIN")
  res=$(https_status "$studio" /)
  is_login_redirect "${res%% *}" "${res#* }" && rc=0 || rc=$?
  check "Studio $studio -> 307 login" "$rc" "$res"

  # 7. a green smoke deletes its project through the API (which also exercises project deletion);
  #    a failed one keeps it for debugging, and the next smoke removes it.
  if [ "$SMOKE_FAIL" = 0 ] && [ "${SMT_AIL_SMOKE_KEEP:-0}" != 1 ]; then
    delete_smoke_project "$id" "$slug" "delete project $slug"
  fi

  if [ "$SMOKE_FAIL" = 0 ]; then log "smoke: all green (project $slug)"; else log "smoke: FAILED"; fi
  return "$SMOKE_FAIL"
}

# --- down ----------------------------------------------------------------------------------------

tenants() {
  # Compose projects of per-project stacks this preview created: containers whose working dir is
  # under <data>/projects/, plus folders there (volumes can outlive their containers). A project
  # with any container working elsewhere belongs to another stack and is dropped (lib.sh).
  local -a folders=()
  if [ -d "$DATA/projects" ] && [ ! -L "$DATA/projects" ]; then
    mapfile -d '' -t folders < <(find "$DATA/projects" -mindepth 1 -maxdepth 1 -type d -printf '%f\0' 2>/dev/null || true)
  fi
  docker ps -a --format '{{.Label "com.docker.compose.project"}}{{"\t"}}{{.Label "com.docker.compose.project.working_dir"}}' \
    | tenant_projects "$DATA" "${folders[@]}"
}

cmd_down() {
  local purge=0
  case "${1:-}" in
    "") ;;
    --purge) purge=1 ;;
    *) die "usage: $0 down [--purge]" ;;
  esac
  [ "$#" -le 1 ] || die "usage: $0 down [--purge]"
  lock
  # Every check runs before the first docker action, so a wrong SMT_AIL_DATA does nothing.
  # 1. The control plane must be this data dir's (or absent): never tear down another instance.
  control_plane_is_ours_or_die
  # 2. Tenant stacks and the data dir are only acted on when the dir is the harness's own.
  local have_data=0 why
  why=$(data_dir_path_ok "$DATA") || die "not acting on $DATA: $why"
  if [ -e "$DATA" ] || [ -L "$DATA" ]; then
    why=$(check_purge_target "$DATA") || die "not acting on $DATA: $why"
    have_data=1
  fi
  local -a tenant_list=()
  if [ "$have_data" = 1 ]; then
    mapfile -t tenant_list < <(tenants)
  else
    # The data dir is gone (deleted by hand), but stacks the panel started from it may still run.
    # They are this preview's only if the control plane still carries this dir's label; otherwise
    # nothing proves it, so name them and fail instead of reporting a clean host.
    mapfile -t tenant_list < <(tenants)
    if [ "${#tenant_list[@]}" -gt 0 ] && ! control_plane_has_owner "$DATA"; then
      die "$DATA is gone, but stacks working under $DATA/projects still exist: ${tenant_list[*]}." \
        "No $SMT_AIL_PROJECT object proves they are this preview's, so they are left alone. Remove each" \
        "by hand: docker ps -aq --filter label=com.docker.compose.project=<name> | xargs -r docker rm -f," \
        "then the same for 'docker volume ls -q' / 'docker network ls -q' with volume rm / network rm."
    fi
    [ "${#tenant_list[@]}" = 0 ] || log "$DATA is gone; its control plane still owns tenant stacks: ${tenant_list[*]}"
  fi

  # Panel images to remove on purge, read before anything is removed: the images list in the data
  # dir, plus the image of the panel container labelled with this data dir (covers a deleted dir).
  local -a images=()
  if [ "$purge" = 1 ]; then
    mapfile -t images < <( {
      [ "$have_data" = 0 ] || harness_images
      docker ps -a --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" \
        --filter "label=ail.smt-preview.data=$DATA" --format '{{.Image}}'
    } | grep -xE 'ail/supabase-multitenant:[0-9a-f]{12}' | awk '!seen[$0]++' || true)
  fi

  local p
  if [ "$have_data" = 1 ] && [ -f "$STATE" ] && secrets_shape_ok; then
    if [ "$purge" = 1 ]; then compose down -v --remove-orphans; else compose down --remove-orphans; fi
  else
    log "no state at $DATA; control plane by label only"
    docker ps -aq --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" | xargs -r docker rm -f >/dev/null
  fi
  for p in "${tenant_list[@]}"; do
    if [ "$purge" = 1 ]; then
      log "removing tenant stack $p (containers, volumes, network)"
      docker ps -aq --filter "label=com.docker.compose.project=$p" | xargs -r docker rm -f >/dev/null
      docker volume ls -q --filter "label=com.docker.compose.project=$p" | xargs -r docker volume rm >/dev/null
      docker network ls -q --filter "label=com.docker.compose.project=$p" | xargs -r docker network rm >/dev/null
    else
      log "stopping tenant stack $p"
      docker ps -q --filter "label=com.docker.compose.project=$p" | xargs -r docker stop >/dev/null
    fi
  done
  if [ "$purge" = 1 ]; then
    docker volume ls -q --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" | xargs -r docker volume rm >/dev/null
    docker network ls -q --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" | xargs -r docker network rm >/dev/null
    if [ "$have_data" = 1 ]; then
      # Re-check right before deleting (the dir could have changed while tenants were removed).
      why=$(check_purge_target "$DATA") || die "not purging $DATA: $why"
      # Tenant bind mounts are root-owned (created by the host docker), so delete as root in a
      # throwaway container that only sees the parent of the data dir.
      log "removing $DATA"
      docker run --rm -v "$(dirname "$DATA"):/purge" --entrypoint /bin/rm caddy:2-alpine \
        -rf -- "/purge/$(basename "$DATA")"
      [ ! -e "$DATA" ] || die "$DATA still exists"
    fi
    if [ "${SMT_AIL_KEEP_IMAGE:-0}" != 1 ]; then
      local image
      for image in "${images[@]}"; do
        docker image rm "$image" >/dev/null 2>&1 && log "removed image $image" || true
      done
    fi
  fi
  log "down$([ "$purge" = 1 ] && echo ' --purge'): done"
}

cmd_status() {
  printf 'data:   %s\n' "$DATA"
  local why
  if ! why=$(check_purge_target "$DATA"); then
    printf 'state:  not a harness data dir (%s)\n' "$why"
    docker ps -a --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" --format '{{.Names}}\t{{.Status}}\t{{.Label "ail.smt-preview.data"}}'
    return 0
  fi
  printf 'image:  %s\n' "$(state_get SMT_AIL_PANEL_IMAGE)"
  printf 'core:   %s @ %s\n' "$(state_get SMT_AIL_CORE_REF)" "$(state_get SMT_AIL_CORE_COMMIT)"
  printf 'panel:  https://%s:%s (http://127.0.0.1:%s)\n' "$PANEL_HOST" "$HTTPS_PORT" "$PANEL_PORT"
  docker ps -a --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" --format '{{.Names}}\t{{.Status}}\t{{.Label "ail.smt-preview.data"}}'
  local p
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    docker ps -a --filter "label=com.docker.compose.project=$p" --format '{{.Names}}\t{{.Status}}'
  done < <(tenants)
}

case "${1:-}" in
  up) cmd_up ;;
  smoke) cmd_smoke ;;
  down) shift; cmd_down "$@" ;;
  status) cmd_status ;;
  *) echo "usage: $0 up|smoke|down [--purge]|status" >&2; exit 2 ;;
esac
