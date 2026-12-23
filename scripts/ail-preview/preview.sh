#!/usr/bin/env bash
# SC2319: `$([ cond ]; echo $?)` deliberately turns a condition into the 0/1 that check() takes.
# SC1090: the secrets file is sourced from a runtime path. SC2317: shell-guard fallback.
# shellcheck disable=SC2319,SC1090,SC2317
# AIL preview harness for supabase-multitenant: build the current checkout, run it behind HTTPS,
# smoke-test it, tear it down. See README.md next to this file.
#
#   flock /home/lasse/.hermes/smt-preview.lock scripts/ail-preview/preview.sh up
#   flock /home/lasse/.hermes/smt-preview.lock scripts/ail-preview/preview.sh smoke
#   flock /home/lasse/.hermes/smt-preview.lock scripts/ail-preview/preview.sh down [--purge]
#   scripts/ail-preview/preview.sh status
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

REPO=$(git -C "$HERE" rev-parse --show-toplevel)
LOCK=${SMT_AIL_LOCK:-/home/lasse/.hermes/smt-preview.lock}
DATA=${SMT_AIL_DATA:-$HOME/.local/share/smt-ail-preview}
BASE_DOMAIN=${SMT_AIL_BASE_DOMAIN:-127-0-0-1.sslip.io}
CORE_REF=${SUPABASE_CORE_REF:-$SMT_AIL_DEFAULT_CORE_REF}
CORE_REPO=${SUPABASE_CORE_REPO_URL:-https://github.com/supabase/supabase}
PANEL_HOST="panel.$BASE_DOMAIN"
HTTPS_PORT=3543
PANEL_PORT=3100
SMOKE_EMAIL=${SMT_AIL_SMOKE_EMAIL:-smoke@smt-ail.test}

SECRETS="$DATA/.env"
STATE="$DATA/state.env"

log() { printf '[ail-preview] %s\n' "$*" >&2; }
die() { printf '[ail-preview] ERROR: %s\n' "$*" >&2; exit 1; }

require_lock() {
  # The lock serialises every container-starting preview on this host (disk is limited). It must
  # be held by the caller: if we can take it ourselves, nobody is holding it.
  [ -e "$LOCK" ] || : >"$LOCK"
  if flock -n "$LOCK" true 2>/dev/null; then
    die "run under the preview lock: flock $LOCK $0 $*"
  fi
}

compose() {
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

seed_core() {
  # <data>/core at a pinned supabase/supabase ref, only the docker/ tree the panel reads.
  local core="$DATA/core" want
  want=$(git ls-remote "$CORE_REPO" "refs/tags/$CORE_REF^{}" "refs/tags/$CORE_REF" "refs/heads/$CORE_REF" \
    | awk 'NR==1 || /\^\{\}$/ {c=$1} END {print c}')
  if [ -z "$want" ]; then
    case "$CORE_REF" in
      [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) want=$CORE_REF ;;
      *) die "SUPABASE_CORE_REF '$CORE_REF' not found in $CORE_REPO" ;;
    esac
  fi
  if [ -d "$core/.git" ]; then
    local have
    have=$(git -C "$core" rev-parse HEAD)
    case "$have" in
      "$want"*) log "core already at $CORE_REF ($have)"; printf '%s\n' "$have"; return 0 ;;
      *) die "core is at $have, SUPABASE_CORE_REF $CORE_REF is $want; run 'down --purge' first" ;;
    esac
  fi
  log "seeding $core from $CORE_REPO at $CORE_REF ($want), docker/ only"
  git init -q "$core"
  git -C "$core" remote add origin "$CORE_REPO"
  git -C "$core" sparse-checkout set docker
  git -C "$core" fetch -q --depth 1 --filter=blob:none origin "$want"
  git -C "$core" -c advice.detachedHead=false checkout -q FETCH_HEAD
  [ -f "$core/docker/docker-compose.yml" ] || die "seeded core has no docker/docker-compose.yml"
  [ -f "$core/docker/volumes/api/envoy/lds.template.yaml" ] || die "seeded core has no envoy lds.template.yaml"
  git -C "$core" rev-parse HEAD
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
    image=$("$REPO/scripts/ail-build-image.sh" HEAD | tail -n1) || die "image build failed"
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
  for i in $(seq 1 90); do
    if curl -sf --max-time 5 "http://127.0.0.1:$PANEL_PORT/api/health" >/dev/null 2>&1 \
      && [ "$(https_status "$PANEL_HOST" /auth/login | cut -d' ' -f1)" = 200 ]; then
      return 0
    fi
    sleep 2
  done
  return 1
}

cmd_up() {
  require_lock up
  case "$DATA" in /*) ;; *) die "SMT_AIL_DATA must be absolute: $DATA" ;; esac
  if docker inspect smbt-shared-gateway >/dev/null 2>&1; then
    # The panel rewrites and restarts this fixed-name container on every project change.
    die "a container named smbt-shared-gateway exists on this host; the preview panel would take it over"
  fi
  mkdir -p "$DATA"
  [ -e "$DATA/$SMT_AIL_MARKER" ] || printf 'created by scripts/ail-preview/preview.sh\n' >"$DATA/$SMT_AIL_MARKER"
  ensure_secrets
  local core_commit image
  core_commit=$(seed_core | tail -n1)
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

cmd_smoke() {
  require_lock smoke
  [ -f "$SECRETS" ] && [ -f "$STATE" ] || die "no preview at $DATA; run 'up' first"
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

  # 4. create + deploy a project
  code=$(jq -n '{name: "smoke", description: "ail-preview smoke test"}' \
    | "${C[@]}" --max-time 120 -o "$work/body" -w '%{http_code}' -H 'content-type: application/json' --data-binary @- "$base/api/projects")
  local id slug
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

  if [ "$SMOKE_FAIL" = 0 ]; then log "smoke: all green (project $slug)"; else log "smoke: FAILED"; fi
  return "$SMOKE_FAIL"
}

# --- down ----------------------------------------------------------------------------------------

tenants() {
  # Compose projects of per-project stacks this preview created: containers whose working dir is
  # under <data>/projects/, plus any project named after a folder there (volumes can outlive them).
  {
    docker ps -a --format '{{.Label "com.docker.compose.project"}}{{"\t"}}{{.Label "com.docker.compose.project.working_dir"}}' \
      | tenant_projects "$DATA"
    if [ -d "$DATA/projects" ]; then
      find "$DATA/projects" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null || true
    fi
  } | grep -E '^[a-z0-9][a-z0-9_-]*$' | awk '!seen[$0]++'
}

cmd_down() {
  require_lock down
  local purge=0
  [ "${1:-}" = --purge ] && purge=1
  local p
  if [ -f "$STATE" ] && [ -f "$SECRETS" ]; then
    if [ "$purge" = 1 ]; then compose down -v --remove-orphans; else compose down --remove-orphans; fi
  else
    log "no state at $DATA; control plane by label only"
    docker ps -aq --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" | xargs -r docker rm -f >/dev/null
  fi
  for p in $(tenants); do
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
    local image
    image=$(state_get SMT_AIL_PANEL_IMAGE)
    if [ -d "$DATA" ]; then
      local why
      why=$(check_purge_target "$DATA") || die "not purging $DATA: $why"
      # Tenant bind mounts are root-owned (created by the host docker), so delete as root in a
      # throwaway container that only sees the parent of the data dir.
      log "removing $DATA"
      docker run --rm -v "$(dirname "$DATA"):/purge" --entrypoint /bin/rm caddy:2-alpine \
        -rf -- "/purge/$(basename "$DATA")"
      [ ! -e "$DATA" ] || die "$DATA still exists"
    fi
    if [ -n "$image" ] && [ "${SMT_AIL_KEEP_IMAGE:-0}" != 1 ]; then
      docker image rm "$image" >/dev/null 2>&1 && log "removed image $image" || true
    fi
  fi
  log "down$([ "$purge" = 1 ] && echo ' --purge'): done"
}

cmd_status() {
  printf 'data:   %s\n' "$DATA"
  printf 'image:  %s\n' "$(state_get SMT_AIL_PANEL_IMAGE)"
  printf 'core:   %s @ %s\n' "$(state_get SMT_AIL_CORE_REF)" "$(state_get SMT_AIL_CORE_COMMIT)"
  printf 'panel:  https://%s:%s (http://127.0.0.1:%s)\n' "$PANEL_HOST" "$HTTPS_PORT" "$PANEL_PORT"
  docker ps -a --filter "label=com.docker.compose.project=$SMT_AIL_PROJECT" --format '{{.Names}}\t{{.Status}}'
  local p
  for p in $(tenants); do
    docker ps -a --filter "label=com.docker.compose.project=$p" --format '{{.Names}}\t{{.Status}}'
  done
}

case "${1:-}" in
  up) cmd_up ;;
  smoke) cmd_smoke ;;
  down) shift; cmd_down "$@" ;;
  status) cmd_status ;;
  *) echo "usage: $0 up|smoke|down [--purge]|status" >&2; exit 2 ;;
esac
