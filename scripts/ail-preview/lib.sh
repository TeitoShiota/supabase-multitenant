# shellcheck shell=bash
# Pure helpers for preview.sh. Sourced by preview.sh and selftest.sh; nothing here talks to
# Docker or the network, so it can be tested without a daemon.

# shellcheck disable=SC2034  # the constants below are used by preview.sh

# Compose project name of the harness's control plane (db + panel + proxy).
SMT_AIL_PROJECT=smt-ail
# Default pinned Supabase self-hosted release used to seed <data>/core.
# self-hosted/v0.8.7 = supabase/supabase 9a003b4ac084 (2026-12-21), the same image set the
# live preview on ail-ws-lasse runs (studio 2026.12.21, gotrue v2.200.0, postgres 17.6.1.136).
# Its docker/ tree (9cd121152a4f) is identical to the panel's own pin DEFAULT_CORE_REF
# (src/lib/core-seed.ts, cb36bb53949a); bump both together.
SMT_AIL_DEFAULT_CORE_REF=self-hosted/v0.8.7
# The marker that proves a directory was created by this harness; purge refuses without it.
SMT_AIL_MARKER=.smt-ail-preview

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
# the compose projects whose working dir lies under <data-dir>/projects/, i.e. the per-project
# stacks the preview panel created. Anything else on the host (another preview, other stacks)
# is never matched.
tenant_projects() {
  local data_dir=${1%/}
  [ -n "$data_dir" ] || return 1
  local prefix="$data_dir/projects/"
  local project workdir
  while IFS=$'\t' read -r project workdir; do
    [ -n "$project" ] || continue
    case "$workdir" in
      "$prefix"?*) printf '%s\n' "$project" ;;
    esac
  done | awk '!seen[$0]++'
}

# Is <dir> safe to delete as a whole? Prints the reason and returns 1 if not.
# Rules: absolute, not /, not $HOME itself, not a parent of $HOME, carries the harness marker,
# and is not Lasse's hand-made live preview.
check_purge_target() {
  local dir=${1%/}
  local home=${HOME%/}
  case "$dir" in
    /*) ;;
    *) echo "not an absolute path: '$1'"; return 1 ;;
  esac
  if [ -z "$dir" ] || [ "$dir" = "/" ]; then echo "refusing to purge /"; return 1; fi
  if [ "$dir" = "$home" ]; then echo "refusing to purge \$HOME"; return 1; fi
  case "$home/" in
    "$dir"/*) echo "refusing to purge a parent of \$HOME: $dir"; return 1 ;;
  esac
  case "$dir" in
    */smt-run|*/smt-run/*) echo "refusing to purge a path inside smt-run (the live preview): $dir"; return 1 ;;
  esac
  if [ ! -e "$dir/$SMT_AIL_MARKER" ]; then
    echo "no $SMT_AIL_MARKER marker in $dir; not created by this harness"
    return 1
  fi
  return 0
}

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
