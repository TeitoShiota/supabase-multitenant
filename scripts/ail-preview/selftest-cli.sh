#!/usr/bin/env bash
# CLI-level tests for preview.sh with a stub `docker` on PATH (no daemon, no network): every docker
# call is logged, and the tests check which calls happen, and which never do, for hostile inputs.
#   bash scripts/ail-preview/selftest-cli.sh
# SC2016: attack strings are literal on purpose.
# shellcheck disable=SC2016
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
P="$HERE/preview.sh"

pass=0
fail=0
eq() { # eq <name> <expected> <actual>
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf 'FAIL %s\n  want: %q\n  got:  %q\n' "$1" "$2" "$3"; fi
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ail-preview-cli.XXXXXX")
tmp=$(realpath -- "$tmp")
holder=""
cleanup() {
  [ -z "$holder" ] || kill "$holder" 2>/dev/null || true
  case "$tmp" in */ail-preview-cli.??????) rm -rf -- "$tmp" ;; esac
}
trap cleanup EXIT

# --- stub docker -------------------------------------------------------------------------------
# STUB_PS: lines "<project>\t<working_dir>" for `docker ps -a --format` (tenant discovery).
# STUB_OWNERS: lines for the control-plane owner label queries. Everything else succeeds silently.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf 'DOCKER %s\n' "$*" >>"$STUB_LOG"
case "$*" in
  inspect*) exit 1 ;;
  "image inspect"*) exit 0 ;;
  *ail.smt-preview.data*) [ -z "${STUB_OWNERS:-}" ] || printf 'obj\t%s\n' "$STUB_OWNERS"; exit 0 ;;
  "ps -a --format"*) [ -z "${STUB_PS:-}" ] || printf '%s\n' "$STUB_PS"; exit 0 ;;
  "ps -aq --filter"*|"ps -q --filter"*) echo "cid-${*##*=}"; exit 0 ;;
  "volume ls -q"*|"network ls -q"*) echo "obj-${*##*=}"; exit 0 ;;
  "run --rm -v "*)
    # the purge container: rm -rf <src>/<name>, only inside the test's temp dir
    src=${4%%:/purge}; name=${!#}; name=${name#/purge/}
    case "$src/$name" in "$STUB_ROOT"/*) rm -rf -- "${src:?}/${name:?}" ;; *) exit 99 ;; esac
    exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$tmp/bin/docker"
# curl: nothing listens in a test, fail fast like a closed port (never reaches a real service)
printf '#!/bin/sh\nexit 7\n' >"$tmp/bin/curl"
chmod +x "$tmp/bin/curl"
export PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/docker.log" STUB_ROOT="$tmp" SMT_AIL_LOCK="$tmp/lock" \
  SMT_AIL_LOCK_WAIT=1 SMT_AIL_HEALTH_WAIT=0
export HOME="$tmp/home"
mkdir -p "$HOME"
run() { # run <args...> -> sets rc, out; resets the docker log first. README form: under flock.
  : >"$STUB_LOG"
  rc=0
  out=$(timeout 30 flock -w 5 "$SMT_AIL_LOCK" bash "$P" "$@" 2>&1) || rc=$?
}
run_bare() { # same, without an outer lock (the script must take it itself)
  : >"$STUB_LOG"
  rc=0
  out=$(timeout 30 bash "$P" "$@" 2>&1) || rc=$?
}
destructive() { grep -cE 'DOCKER (rm|stop|volume rm|network rm|run|compose|pull|build)' "$STUB_LOG" || true; }
calls_on() { grep -c -- "$1" "$STUB_LOG" || true; }

# A fake core repo so `up` gets past seeding without the network.
R="$tmp/corerepo"
mkdir -p "$R/docker/volumes/api/envoy"
printf 'services:\n  a:\n    image: busybox:1\n' >"$R/docker/docker-compose.yml"
: >"$R/docker/volumes/api/envoy/lds.template.yaml"
git -C "$R" init -q && git -C "$R" add -A && git -C "$R" -c user.email=t@t -c user.name=t commit -qm x && git -C "$R" tag v1
export SUPABASE_CORE_REPO_URL="$R" SUPABASE_CORE_REF=v1

# --- #1: up never adopts a non-empty dir; purge cannot delete it afterwards -----------------------
mkdir -p "$tmp/precious/src"; echo keep >"$tmp/precious/src/important.ts"
SMT_AIL_DATA="$tmp/precious" run up
eq "up refuses a non-empty unmarked dir" 1 "$rc"
eq "up left the refused dir untouched" "src" "$(ls -A "$tmp/precious")"
SMT_AIL_DATA="$tmp/precious" run down --purge
eq "down --purge refuses the unmarked dir" 1 "$rc"
eq "down --purge on it made no destructive docker call" 0 "$(destructive)"
eq "the precious file survives" keep "$(cat "$tmp/precious/src/important.ts" 2>/dev/null || true)"

# --- #2: $HOME spelled oddly is refused before anything is written -------------------------------
for d in "$HOME//" "$HOME/." "$HOME/x/.." "$(dirname "$HOME")//$(basename "$HOME")"; do
  SMT_AIL_DATA=$d run up
  eq "up refuses SMT_AIL_DATA=$d" 1 "$rc"
  SMT_AIL_DATA=$d run down --purge
  eq "down --purge refuses SMT_AIL_DATA=$d" 1 "$rc"
  eq "no destructive docker call for $d" 0 "$(destructive)"
done
eq "nothing written into \$HOME" "" "$(ls -A "$HOME")"

# --- #3: down with the live preview's data dir touches nothing ----------------------------------
LIVE="$tmp/scratch/smt-run/data"
mkdir -p "$LIVE/projects/tms-prod-1"
: >"$LIVE/.smt-ail-preview"   # even a marker does not make smt-run purgeable
export STUB_PS=$'tms-prod-1\t'"$LIVE/projects/tms-prod-1/docker"
for mode in "" --purge; do
  # shellcheck disable=SC2086
  SMT_AIL_DATA="$LIVE" run down $mode
  eq "down $mode with smt-run data refuses" 1 "$rc"
  eq "down $mode with smt-run data: no destructive docker call" 0 "$(destructive)"
  eq "down $mode never names tms-prod-1" 0 "$(calls_on tms-prod-1)"
done
SMT_AIL_DATA="$LIVE" run status
eq "status with smt-run data: no tenant listing" 0 "$(calls_on 'project=tms-prod-1')"
unset STUB_PS

# A marked harness dir whose projects/ has a folder named like a foreign live stack.
OWN="$tmp/own"
mkdir -p "$OWN/projects/tms-prod-1" "$OWN/projects/smoke-1"; : >"$OWN/.smt-ail-preview"
export STUB_PS=$'tms-prod-1\t/elsewhere/tms/docker\nsmoke-1\t'"$OWN/projects/smoke-1/docker"
SMT_AIL_DATA="$OWN" run down --purge
eq "down --purge on own dir succeeds" 0 "$rc"
eq "own tenant smoke-1 removed" 1 "$(grep -c 'ps -aq --filter label=com.docker.compose.project=smoke-1' "$STUB_LOG" || true)"
eq "foreign stack named by a folder is never touched" 0 "$(calls_on tms-prod-1)"
eq "own dir purged through docker run" 1 "$(calls_on 'run --rm')"
eq "own dir is gone" no "$([ -e "$OWN" ] && echo yes || echo no)"
unset STUB_PS

# The smt-ail control plane belongs to another data dir: down/up/smoke refuse, touch nothing.
OTHER="$tmp/other"; mkdir -p "$OTHER"; : >"$OTHER/.smt-ail-preview"
export STUB_OWNERS="$tmp/someone-else"
for cmd in "down" "down --purge" "up" "smoke"; do
  # shellcheck disable=SC2086
  SMT_AIL_DATA="$OTHER" run $cmd
  eq "$cmd refuses a control plane owned by another data dir" 1 "$rc"
  eq "$cmd: no destructive docker call" 0 "$(destructive)"
done
eq "other data dir untouched" ".smt-ail-preview" "$(ls -A "$OTHER")"
unset STUB_OWNERS

# --- #4: the script takes the lock itself -------------------------------------------------------
( exec 8>>"$SMT_AIL_LOCK"; flock 8; exec sleep 30 ) &
holder=$!
for _ in $(seq 1 50); do flock -n "$SMT_AIL_LOCK" true 2>/dev/null || break; sleep 0.1; done
SMT_AIL_DATA="$tmp/lockcase" run_bare down
eq "bare down waits, then refuses while another preview holds the lock" 1 "$rc"
eq "no docker call without the lock" 0 "$(grep -c DOCKER "$STUB_LOG" || true)"
kill "$holder"; wait "$holder" 2>/dev/null || true; holder=""
SMT_AIL_DATA="$tmp/lockcase" run down
eq "README form 'flock LOCK preview.sh down' does not deadlock" 0 "$rc"
SMT_AIL_DATA="$tmp/lockcase" run_bare down
eq "bare down works when the lock is free" 0 "$rc"

# --- #5: injection through env values is refused before use ------------------------------------
NEW="$tmp/new"
SMT_AIL_DATA="$NEW" SMT_AIL_BASE_DOMAIN=$'x.test\nSMT_AIL_PANEL_IMAGE=evil/image:1' run up
eq "newline in SMT_AIL_BASE_DOMAIN refused" 1 "$rc"
SMT_AIL_DATA="$NEW" SUPABASE_CORE_REF=$'v1\nSMT_AIL_PANEL_IMAGE=evil/image:1' run up
eq "newline in SUPABASE_CORE_REF refused" 1 "$rc"
SMT_AIL_DATA="$NEW" SUPABASE_CORE_REF='--upload-pack=touch /tmp/pwned' run up
eq "option-shaped SUPABASE_CORE_REF refused" 1 "$rc"
SMT_AIL_DATA="$NEW" SUPABASE_CORE_REPO_URL='ext::sh -c id' run up
eq "ext:: SUPABASE_CORE_REPO_URL refused" 1 "$rc"
SMT_AIL_DATA="$tmp/a:/etc" run up
eq "':' in SMT_AIL_DATA refused (would split the bind mount)" 1 "$rc"
eq "nothing created for refused inputs" "no" "$([ -e "$NEW" ] && echo yes || echo no)"
SMT_AIL_DATA="$NEW" run down --bogus
eq "down with an unknown flag refuses" 1 "$rc"
SMT_AIL_DATA="$NEW" SMT_AIL_LOCK_WAIT='1; touch /tmp/x' run down
eq "non-numeric SMT_AIL_LOCK_WAIT refused" 1 "$rc"

# --- #6: a half-seeded core is refused with a pointer --------------------------------------------
HALF="$tmp/half"; mkdir -p "$HALF/core"; : >"$HALF/.smt-ail-preview"; git init -q "$HALF/core"
SMT_AIL_DATA="$HALF" run up
eq "up with a half-seeded core fails" 1 "$rc"
eq "the error points at down --purge" 1 "$(grep -c "down --purge" <<<"$out" || true)"

# --- up on a fresh dir: marker, 0600 secrets, seeded core, state (health wait 0 -> stops there) -
FRESH="$tmp/fresh/data"
SMT_AIL_DATA="$FRESH" run up
eq "fresh up: marker" yes "$([ -f "$FRESH/.smt-ail-preview" ] && echo yes)"
eq "fresh up: secrets 0600" 600 "$(stat -c %a "$FRESH/.env" 2>/dev/null || true)"
eq "fresh up: core seeded" yes "$([ -f "$FRESH/core/docker/docker-compose.yml" ] && echo yes)"
eq "fresh up: state records the canonical data dir" "SMT_AIL_DATA=$FRESH" "$(grep '^SMT_AIL_DATA=' "$FRESH/state.env" 2>/dev/null || true)"
eq "fresh up: compose got the validated data dir" 1 "$(grep -c 'DOCKER compose -p smt-ail' "$STUB_LOG" | awk '{print ($1>0)}')"
eq "fresh up: no secret value in the output" 0 "$(grep -cE '[0-9a-f]{48}' <<<"$out" || true)"
# up again on the same dir is accepted (idempotent), and a tampered .env is refused, not sourced
SMT_AIL_DATA="$FRESH" run up
eq "second up passes the data-dir checks" 0 "$(grep -c 'refusing\|not acting' <<<"$out" || true)"
mkdir -p "$FRESH"
printf 'POSTGRES_PASSWORD=$(touch %s/pwned)\n' "$tmp" >"$FRESH/.env"
SMT_AIL_DATA="$FRESH" run smoke
eq "smoke refuses a tampered .env" 1 "$rc"
eq "tampered .env was not sourced" no "$([ -e "$tmp/pwned" ] && echo yes || echo no)"
SMT_AIL_DATA="$FRESH" run down
eq "down with a tampered .env falls back to label-only, no compose" 0 "$(grep -c 'DOCKER compose' "$STUB_LOG" || true)"

echo "selftest-cli: $pass passed, $fail failed"
[ "$fail" = 0 ]
