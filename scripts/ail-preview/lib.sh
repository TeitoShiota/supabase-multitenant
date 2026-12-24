# shellcheck shell=bash
# Helpers for preview.sh. Sourced by preview.sh and selftest.sh. Nothing here talks to Docker;
# only seed_core and take_lock touch git / the lock file, so all of it is testable without a daemon.

# shellcheck disable=SC2034  # the constants below are used by preview.sh

# Compose project name of the harness's control plane (db + panel + proxy).
SMT_AIL_PROJECT=smt-ail
# Default pinned Supabase self-hosted release used to seed <data>/core.
# self-hosted/v0.8.7 = supabase/supabase 9a003b4ac084 (2026-12-21), the same image set the
# live preview on ail-ws-lasse runs (studio 2026.12.21, gotrue v2.200.0, postgres 17.6.1.136).
# Its docker/ tree (9cd121152a4f) is identical to the panel's own pin DEFAULT_CORE_REF
# (src/lib/core-seed.ts, cb36bb53949a); bump both together.
SMT_AIL_DEFAULT_CORE_REF=self-hosted/v0.8.7
# The marker that proves a directory was created (or found empty) by this harness. Purge and
# every tenant action refuse a data dir without it.
SMT_AIL_MARKER=.smt-ail-preview
# Compose project names the panel gives tenant stacks (slugs); anything else is never touched.
SMT_AIL_TENANT_RE='^[a-z0-9][a-z0-9_-]{0,62}$'

# --- git environment -----------------------------------------------------------------------------

# Unset git's repository-local env vars (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, ...). Git exports
# them to hooks, and they beat `git -C <dir>`: inherited, they turn every git call here (the repo
# lookup, the dirty check, the build, the core seed) onto another repository.
clear_git_env() {
  # shellcheck disable=SC2046  # git prints one variable name per line
  unset $(git rev-parse --local-env-vars 2>/dev/null) \
    GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES \
    GIT_COMMON_DIR GIT_PREFIX GIT_IMPLICIT_WORK_TREE GIT_GRAFT_FILE GIT_SHALLOW_FILE \
    GIT_NO_REPLACE_OBJECTS GIT_REPLACE_REF_BASE GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT
}

# --- input validation ----------------------------------------------------------------------------

# Canonical absolute form of a data dir (no //, /., .., symlinks), restricted to a charset that is
# safe in a compose bind mount (no ':'), an env file (no newline) and a shell word. Prints it.
resolve_data_dir() {
  local in=$1 out
  case "$in" in /*) ;; *) echo "SMT_AIL_DATA must be an absolute path: '$in'" >&2; return 1 ;; esac
  case "$in" in *$'\n'*) echo "SMT_AIL_DATA contains a newline" >&2; return 1 ;; esac
  out=$(realpath -m -- "$in") || return 1
  if ! [[ $out =~ ^/[A-Za-z0-9._/-]+$ ]]; then
    echo "SMT_AIL_DATA may only contain A-Z a-z 0-9 . _ - /: '$out'" >&2
    return 1
  fi
  printf '%s\n' "$out"
}

# A DNS name for the preview's hosts: lowercase labels, no trailing dot, at most 253 chars.
valid_base_domain() {
  local d=$1 label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
  [ "${#d}" -le 253 ] && [[ $d =~ ^$label(\.$label)*$ ]]
}

# A git ref name (tag/branch) or a full commit sha that is safe on a git command line and in an
# env file: no leading '-', no whitespace/control chars, and accepted by git check-ref-format.
valid_core_ref() {
  local r=$1
  [[ $r =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || return 1
  git check-ref-format --allow-onelevel "$r" >/dev/null 2>&1
}

# The supabase/supabase clone source: an https URL or an absolute local path (mirrors, tests).
valid_repo_url() {
  local u=$1
  [[ $u =~ ^https://[A-Za-z0-9][A-Za-z0-9._~:/@%+=-]*$ ]] || [[ $u =~ ^/[A-Za-z0-9._/-]+$ ]]
}

# --- the lock ------------------------------------------------------------------------------------

# Hold <lockfile> for the rest of the process, waiting up to <seconds>. If the caller already holds
# it through `flock <lockfile> preview.sh ...`, the inherited descriptor is re-locked (same open
# file description, so no self-deadlock). Exports the fd in SMT_AIL_LOCK_FD. Returns 1 if busy.
take_lock() {
  local lock=$1 wait=${2:-0} f fd
  for f in /proc/"$BASHPID"/fd/*; do
    fd=${f##*/}
    [ "$f" -ef "$lock" ] || continue
    if flock -n "$fd" 2>/dev/null; then
      SMT_AIL_LOCK_FD=$fd
      return 0
    fi
  done
  exec {SMT_AIL_LOCK_FD}>>"$lock" || return 1
  flock -n "$SMT_AIL_LOCK_FD" 2>/dev/null && return 0
  echo "[ail-preview] another preview holds $lock; waiting up to ${wait}s" >&2
  flock -w "$wait" "$SMT_AIL_LOCK_FD" 2>/dev/null && return 0
  echo "[ail-preview] ERROR: $lock is still held by another preview" >&2
  exec {SMT_AIL_LOCK_FD}>&-
  return 1
}

# --- compose / tenants ---------------------------------------------------------------------------

# Print every image referenced by a compose file, one per line, de-duplicated, in file order.
# Only literal `image:` values are returned; an interpolated one (`${...}`) is skipped because
# it cannot be pulled without the project's env.
compose_images() {
  local file=$1
  sed -nE 's/^[[:space:]]+image:[[:space:]]*["'\'']?([^"'\''[:space:]#]+)["'\'']?.*$/\1/p' "$file" \
    | grep -v '\$' \
    | awk '!seen[$0]++'
}

# Read "<compose-project>\t<working-dir>" lines on stdin (from `docker ps -a --format`) and print
# the compose projects of the per-project stacks the preview panel created under <data-dir>.
# Candidates: projects with a container whose working dir lies under <data-dir>/projects/, plus the
# folder names given as extra arguments (a stack whose containers are gone can still own volumes).
# A candidate is dropped when ANY container of that project has its working dir elsewhere (or
# none): then the project name belongs to another stack on the host and is never touched.
# Usage: tenant_projects <data-dir> [folder-name...] <docker-ps-lines
tenant_projects() {
  local data_dir=${1%/}
  [ -n "$data_dir" ] || return 1
  shift
  local prefix="$data_dir/projects/" project workdir name
  local -A ours=() foreign=()
  local -a order=()
  while IFS=$'\t' read -r project workdir; do
    [ -n "$project" ] || continue
    case "$workdir" in
      "$prefix"?*)
        [ -n "${ours[$project]:-}" ] || order+=("$project")
        ours[$project]=1
        ;;
      *) foreign[$project]=1 ;;
    esac
  done
  for name in "$@"; do
    [ -n "$name" ] || continue
    [ -n "${ours[$name]:-}" ] || order+=("$name")
    ours[$name]=1
  done
  for name in "${order[@]}"; do
    [[ $name =~ $SMT_AIL_TENANT_RE ]] || continue
    [ "$name" != "$SMT_AIL_PROJECT" ] || continue
    [ -z "${foreign[$name]:-}" ] || continue
    printf '%s\n' "$name"
  done
}

# Read "<object-name>\t<ail.smt-preview.data label>" lines on stdin (control-plane containers,
# volumes, networks) and print, de-duplicated, every owner that is not <data-dir> ("<none>" for an
# unlabelled object). Empty output = every control-plane object belongs to this data dir.
foreign_owners() {
  local data_dir=${1%/} name owner
  while IFS=$'\t' read -r name owner || [ -n "$name" ]; do
    [ -n "$name" ] || continue
    [ "$owner" = "$data_dir" ] && continue
    printf '%s\n' "${owner:-<none>}"
  done | awk '!seen[$0]++'
}

# Static path rules shared by claim_data_dir and check_purge_target: canonical absolute path, not /,
# not $HOME or one of its parents, not inside the live preview's smt-run. Prints why on refusal.
data_dir_path_ok() {
  local dir=$1 canon home
  case "$dir" in
    /*) ;;
    *) echo "not an absolute path: '$dir'"; return 1 ;;
  esac
  canon=$(realpath -m -- "$dir" 2>/dev/null) || { echo "cannot resolve '$dir'"; return 1; }
  # A trailing slash is the only spelling difference tolerated; //, /., .. and symlinks are not.
  if [ "$canon" != "$dir" ] && [ "$canon/" != "$dir" ]; then
    echo "not a canonical path (resolves to $canon): '$dir'"
    return 1
  fi
  if [ "$canon" = "/" ]; then echo "refusing /"; return 1; fi
  home=$(realpath -m -- "${HOME:-/}" 2>/dev/null) || home=/
  if [ "$canon" = "$home" ]; then echo "refusing \$HOME"; return 1; fi
  case "$home/" in
    "$canon"/*) echo "refusing a parent of \$HOME: $canon"; return 1 ;;
  esac
  case "$canon/" in
    */smt-run/*) echo "refusing a path inside smt-run (the live preview): $canon"; return 1 ;;
  esac
  return 0
}

# Make <dir> the harness's data dir: create it (marker inside) when missing, stamp it when it is an
# empty dir, accept it when it already carries the marker, refuse anything else. A non-empty dir
# without the marker is never adopted, so `down --purge` can only delete what `up` made.
claim_data_dir() {
  local dir=${1%/} why
  why=$(data_dir_path_ok "$1") || { echo "$why" >&2; return 1; }
  if [ -L "$dir/$SMT_AIL_MARKER" ] || { [ -e "$dir/$SMT_AIL_MARKER" ] && [ ! -f "$dir/$SMT_AIL_MARKER" ]; }; then
    echo "$dir/$SMT_AIL_MARKER is not a regular file" >&2
    return 1
  fi
  if [ -f "$dir/$SMT_AIL_MARKER" ] && [ -d "$dir" ] && [ ! -L "$dir" ]; then
    return 0
  fi
  if [ -e "$dir" ] || [ -L "$dir" ]; then
    if [ ! -d "$dir" ] || [ -L "$dir" ]; then
      echo "$dir exists and is not a directory" >&2
      return 1
    fi
    if [ -n "$(find "$dir" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]; then
      echo "$dir is not empty and has no $SMT_AIL_MARKER marker; choose a new or empty SMT_AIL_DATA" >&2
      return 1
    fi
  else
    mkdir -p -- "$dir" || return 1
  fi
  printf 'created by scripts/ail-preview/preview.sh\n' >"$dir/$SMT_AIL_MARKER"
}

# Is <dir> safe to delete as a whole, and safe to act on its tenant stacks? Prints the reason and
# returns 1 if not: the path rules above plus a regular-file harness marker.
check_purge_target() {
  local dir=${1%/}
  data_dir_path_ok "$1" || return 1
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then echo "not a directory: $dir"; return 1; fi
  if [ ! -f "$dir/$SMT_AIL_MARKER" ] || [ -L "$dir/$SMT_AIL_MARKER" ]; then
    echo "no $SMT_AIL_MARKER marker in $dir; not created by this harness"
    return 1
  fi
  return 0
}

# Seed <core-dir> with the docker/ tree of <repo> at <ref> (tag, branch or full sha); print the
# commit. Atomic: it is fetched into a temp dir next to <core-dir> and renamed into place only when
# complete, so an interrupted seed never leaves a half-made core. An existing core must be complete
# and at the same commit; otherwise refuse with a pointer to `down --purge`.
# Usage: seed_core <core-dir> <repo-url> <ref>
# Runs in a subshell so the cleared git env and GIT_TERMINAL_PROMPT stay local to it.
seed_core() (
  local core=${1%/} repo=$2 ref=$3 parent want have tmp
  parent=$(dirname -- "$core")
  clear_git_env
  export GIT_TERMINAL_PROMPT=0
  want=$(git ls-remote -- "$repo" "refs/tags/$ref^{}" "refs/tags/$ref" "refs/heads/$ref" 2>/dev/null \
    | awk -v r="$ref" '$2=="refs/tags/"r"^{}" {p=$1} $2=="refs/tags/"r {t=$1} $2=="refs/heads/"r {h=$1}
        END {print (p!="" ? p : (t!="" ? t : h))}') || want=""
  if [ -z "$want" ]; then
    if [[ $ref =~ ^[0-9a-f]{40}$ ]]; then
      want=$ref
    else
      echo "SUPABASE_CORE_REF '$ref' not found in $repo (use a tag, a branch or a full 40-char sha)" >&2
      return 1
    fi
  fi
  if [ -e "$core" ] || [ -L "$core" ]; then
    have=""
    if [ -d "$core/.git" ] && [ ! -L "$core" ]; then
      have=$(git -C "$core" rev-parse -q --verify 'HEAD^{commit}' 2>/dev/null) || have=""
    fi
    if [ -z "$have" ] || [ ! -f "$core/docker/docker-compose.yml" ]; then
      echo "$core is incomplete (an earlier seed was interrupted); run 'down --purge' and 'up' again" >&2
      return 1
    fi
    case "$have" in
      "$want") echo "[ail-preview] core already at $ref ($have)" >&2; printf '%s\n' "$have"; return 0 ;;
      *) echo "core is at $have, SUPABASE_CORE_REF $ref is $want; run 'down --purge' first" >&2; return 1 ;;
    esac
  fi
  mkdir -p -- "$parent" || return 1
  # leftovers of a seed that was killed before its rename
  find "$parent" -mindepth 1 -maxdepth 1 -type d -name '.core.tmp.*' -exec rm -rf -- {} + 2>/dev/null || true
  tmp=$(mktemp -d "$parent/.core.tmp.XXXXXX") || return 1
  echo "[ail-preview] seeding $core from $repo at $ref ($want), docker/ only" >&2
  if git init -q "$tmp" \
    && git -C "$tmp" remote add origin "$repo" \
    && git -C "$tmp" sparse-checkout set docker \
    && git -C "$tmp" fetch -q --depth 1 --filter=blob:none origin "$want" 2>/dev/null \
    && git -C "$tmp" -c advice.detachedHead=false checkout -q FETCH_HEAD 2>/dev/null \
    && [ "$(git -C "$tmp" rev-parse HEAD)" = "$want" ] \
    && [ -f "$tmp/docker/docker-compose.yml" ] \
    && [ -f "$tmp/docker/volumes/api/envoy/lds.template.yaml" ] \
    && mv -T -- "$tmp" "$core"; then
    git -C "$core" rev-parse HEAD
    return 0
  fi
  rm -rf -- "$tmp"
  echo "seeding core from $repo at $ref ($want) failed (fetch, or no docker/docker-compose.yml and envoy lds.template.yaml)" >&2
  return 1
)

# Image tag for a commit: ail/supabase-multitenant:<12-char sha>.
panel_image_for() {
  printf 'ail/supabase-multitenant:%s\n' "$1"
}

# The Studio host of a project slug under the preview's base domain.
studio_host_for() {
  printf '%s-studio.%s\n' "$1" "$2"
}

# Read "<name> <state> <health>" lines on stdin (docker inspect; health is "none" without a
# healthcheck) and print "<name>:<problem>" for every container that is not running, or whose
# healthcheck is not healthy. Empty output = all good.
unhealthy_containers() {
  local name state health
  while read -r name state health; do
    [ -n "$name" ] || continue
    name=${name#/}
    if [ "$state" != running ]; then
      printf '%s:%s\n' "$name" "$state"
    elif [ "$health" != healthy ] && [ "$health" != none ]; then
      printf '%s:%s\n' "$name" "$health"
    fi
  done
}

# Does an HTTP status/location pair look like the unauthenticated Studio bounce?
# Usage: is_login_redirect <status> <location>
is_login_redirect() {
  [ "$1" = "307" ] || return 1
  case "$2" in
    */auth/login*) return 0 ;;
    *) return 1 ;;
  esac
}
