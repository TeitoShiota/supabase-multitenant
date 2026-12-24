#!/usr/bin/env bash
# CLI-level tests for preview.sh with a stub `docker` on PATH (no daemon, no network): every docker
# call is logged, and the tests check which calls happen, and which never do, for hostile inputs.
#   bash scripts/ail-preview/selftest-cli.sh
# SC2016: attack strings are literal on purpose.
# shellcheck disable=SC2016
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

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
  [ -n "${KEEP_TMP:-}" ] || case "$tmp" in */ail-preview-cli.??????) rm -rf -- "$tmp" ;; esac
}
trap cleanup EXIT

# --- stub docker -------------------------------------------------------------------------------
# STUB_PS: lines "<project>\t<working_dir>" for `docker ps -a --format` (tenant discovery).
# STUB_OWNERS: lines for the control-plane owner label queries. Everything else succeeds silently.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf 'DOCKER %s\n' "$*" >>"$STUB_LOG"
# A tenant the smoke curl stub deleted ($STUB_STATE/deleted-<project>) has no objects any more.
gone() { [ -e "$STUB_STATE/deleted-$1" ]; }
all="$*"
case "$*" in
  "inspect --format"*) for c in "${@:4}"; do printf '/%s running healthy\n' "$c"; done; exit 0 ;;
  inspect*) exit 1 ;;
  "image inspect"*) [ -z "${STUB_NO_IMAGE:-}" ] || exit 1; exit 0 ;;
  *"--format {{.Image}}") [ -z "${STUB_PANEL_IMAGE:-}" ] || printf '%s\n' "$STUB_PANEL_IMAGE"; exit 0 ;;
  *ail.smt-preview.data*) [ -z "${STUB_OWNERS:-}" ] || printf 'obj\t%s\n' "$STUB_OWNERS"; exit 0 ;;
  "ps -a --format"*) [ -z "${STUB_PS:-}" ] || printf '%s\n' "$STUB_PS"; exit 0 ;;
  "ps -aq --filter"*|"ps -q --filter"*) p=${all##*=}; gone "$p" || echo "cid-$p"; exit 0 ;;
  "ps --filter"*" -q") p=${3##*=}; gone "$p" || echo "cid-$p"; exit 0 ;;
  "ps --filter"*"--format"*) p=${3##*=}; gone "$p" || echo "$p-storage"; exit 0 ;;
  "volume ls -q"*|"network ls -q"*) p=${all##*=}; gone "$p" || echo "obj-$p"; exit 0 ;;
  "run --rm -v "*)
    # the purge container: rm -rf <src>/<name>, only inside the test's temp dir
    src=${4%%:/purge}; name=${!#}; name=${name#/purge/}
    case "$src/$name" in "$STUB_ROOT"/*) rm -rf -- "${src:?}/${name:?}" ;; *) exit 99 ;; esac
    exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$tmp/bin/docker"
# curl: nothing listens in a test, fail fast like a closed port (never reaches a real service).
# With STUB_CURL=api it plays the panel API instead (projects kept in $STUB_STATE/projects as
# "<id> <slug> <name>" lines); every call is logged to $STUB_STATE/curl.log as "<METHOD> <url>".
cat >"$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
[ "${STUB_CURL:-}" = api ] || exit 7
out="" fmt="" method="" jar="" url="" data=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -w) fmt=$2; shift ;;
    -X) method=$2; shift ;;
    -c) jar=$2; shift ;;
    -b|-H|--resolve|--max-time) shift ;;
    --data-binary) data=1; shift ;;
    http*) url=$1 ;;
  esac
  shift
done
in=""; [ "$data" = 0 ] || in=$(cat)
[ -n "$method" ] || { [ "$data" = 1 ] && method=POST || method=GET; }
printf '%s %s\n' "$method" "$url" >>"$STUB_STATE/curl.log"
db="$STUB_STATE/projects"; touch "$db"
code=200 redirect="" body='{}'
path=/${url#https://*/}; path=/${path#/}
case "$url" in http://127.0.0.1:*) path=/${url#http://127.0.0.1:*/} ;; esac
case "$method $path" in
  "GET /auth/login") body=login ;;
  "GET /") code=307 redirect="${url%/}/auth/login?next=%2F" ;;   # the Studio host
  "GET /api/health") ;;
  "GET /api/auth/registration-status") body='{"registrationOpen":false}' ;;
  "GET /api/auth/csrf") body='{"csrfToken":"t"}' ;;
  "POST /api/auth/callback/credentials") printf 'h\tFALSE\t/\tTRUE\t0\tsmbt-session\tv\n' >>"$jar" ;;
  "GET /api/projects")
    body=$(awk 'BEGIN{printf "{\"projects\":["} {printf "%s{\"id\":\"%s\",\"slug\":\"%s\",\"name\":\"%s\"}", (NR>1?",":""), $1, $2, $3} END{printf "]}"}' "$db") ;;
  "POST /api/projects")
    n=$(($(cat "$STUB_STATE/counter" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB_STATE/counter"
    name=$(jq -r '.name // ""' <<<"$in" 2>/dev/null | tr -c 'A-Za-z0-9-\n' _)
    printf 'id-%s %s-%s %s\n' "$n" "${name:-noname}" "$n" "${name:-noname}" >>"$db"
    body="{\"project\":{\"id\":\"id-$n\",\"slug\":\"${name:-noname}-$n\"}}" ;;
  "POST /api/projects/"*/deploy) body='{"success":true}' ;;
  "GET /api/projects/"*/services) body='{"groups":[{"name":"core"},{"name":"storage"}]}' ;;
  "POST /api/projects/"*/services) body='{"success":true,"started":["core","storage"]}' ;;
  "DELETE /api/projects/"*)
    id=${path#/api/projects/}
    if [ -n "${STUB_DELETE_FAIL:-}" ]; then code=500 body='{"error":"boom"}'
    elif grep -q "^$id " "$db"; then
      : >"$STUB_STATE/deleted-$(awk -v i="$id" '$1==i {print $2}' "$db")"
      awk -v i="$id" '$1!=i' "$db" >"$db.new"; mv "$db.new" "$db"; body='{"success":true}'
    else code=404; fi ;;
  *) code=404 ;;
esac
if [ -n "$out" ]; then [ "$out" = /dev/null ] || printf '%s' "$body" >"$out"; else printf '%s' "$body"; fi
fmt=${fmt//'%{http_code}'/$code}; printf '%s' "${fmt//'%{redirect_url}'/$redirect}"
STUB
chmod +x "$tmp/bin/curl"
export PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/docker.log" STUB_ROOT="$tmp" SMT_AIL_LOCK="$tmp/lock" \
  SMT_AIL_LOCK_WAIT=1 SMT_AIL_HEALTH_WAIT=0 STUB_STATE="$tmp/state"
mkdir -p "$STUB_STATE"

# preview.sh runs from a throwaway git repo holding a committed copy of the harness, so the tests do
# not depend on the state of the real checkout (`up` refuses a working tree with uncommitted changes).
REPO="$tmp/repo"
mkdir -p "$REPO/scripts/ail-preview"
cp "$HERE"/{preview.sh,lib.sh,compose.yml,Caddyfile} "$REPO/scripts/ail-preview/"
cp "$HERE/../ail-build-image.sh" "$REPO/scripts/"
gitc() { git -C "$REPO" -c user.email=t@t -c user.name=t -c commit.gpgsign=false "$@"; }
gitc init -q
gitc add -A
gitc commit -qm base
P="$REPO/scripts/ail-preview/preview.sh"

export HOME="$tmp/home"
mkdir -p "$HOME"
run() { # run <args...> -> sets rc, out; resets the docker log first. README form: under flock.
  : >"$STUB_LOG"
  rc=0
  out=$(timeout 30 flock -w 5 "$SMT_AIL_LOCK" bash "$P" "$@" 2>&1) || rc=$?
}
run_in() { # run_in <cwd> <args...>: like run, but started from another working directory
  local dir=$1
  shift
  : >"$STUB_LOG"
  rc=0
  out=$(cd "$dir" && timeout 30 flock -w 5 "$SMT_AIL_LOCK" bash "$P" "$@" 2>&1) || rc=$?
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

# === review round 2 ==============================================================================

# --- R2#1: down --purge removes the image of EVERY up, not only the last ------------------------
IMG="$tmp/img/data"
SMT_AIL_DATA="$IMG" run up
img1="ail/supabase-multitenant:$(gitc rev-parse --short=12 HEAD)"
gitc commit -q --allow-empty -m second
SMT_AIL_DATA="$IMG" run up
img2="ail/supabase-multitenant:$(gitc rev-parse --short=12 HEAD)"
eq "two ups on two commits gave two images" 1 "$([ "$img1" != "$img2" ] && echo 1)"
SMT_AIL_DATA="$IMG" STUB_OWNERS="$IMG" SMT_AIL_KEEP_IMAGE=1 run down
eq "plain down removes no image" 0 "$(calls_on 'image rm')"
SMT_AIL_DATA="$IMG" STUB_OWNERS="$IMG" run down --purge
eq "purge succeeds" 0 "$rc"
eq "purge removes the image of the first up" 1 "$(calls_on "image rm $img1")"
eq "purge removes the image of the second up" 1 "$(calls_on "image rm $img2")"
eq "purge removes nothing else" 2 "$(calls_on 'image rm')"
SMT_AIL_DATA="$IMG" run up
SMT_AIL_DATA="$IMG" STUB_OWNERS="$IMG" SMT_AIL_KEEP_IMAGE=1 run down --purge
eq "SMT_AIL_KEEP_IMAGE=1 keeps every image" 0 "$(calls_on 'image rm')"
# a forged images list cannot make purge remove an arbitrary image
SMT_AIL_DATA="$IMG" run up
printf 'postgres:16-alpine\nail/supabase-multitenant:main-f62f372-nav\n' >>"$IMG/images"
SMT_AIL_DATA="$IMG" STUB_OWNERS="$IMG" run down --purge
eq "purge ignores images list lines that are not harness tags" 0 "$(calls_on 'image rm postgres\|image rm ail/supabase-multitenant:main')"

# --- R2#2: data dir deleted by hand; its tenant stacks are not silently left behind --------------
MISS="$tmp/miss/data"
export STUB_PS=$'smoke-9\t'"$MISS/projects/smoke-9/docker"$'\ntms-prod-1\t/elsewhere/tms/docker'
SMT_AIL_DATA="$MISS" STUB_OWNERS="$MISS" STUB_PANEL_IMAGE=ail/supabase-multitenant:0123456789ab run down --purge
eq "missing dir, control plane labelled with it: purge succeeds" 0 "$rc"
eq "missing dir, labelled: its tenant is removed" 1 "$(calls_on 'ps -aq --filter label=com.docker.compose.project=smoke-9')"
eq "missing dir, labelled: its tenant volumes are removed" 1 "$(calls_on 'volume ls -q --filter label=com.docker.compose.project=smoke-9')"
eq "missing dir: a stack working elsewhere is never touched" 0 "$(calls_on tms-prod-1)"
eq "missing dir: the labelled panel container's image is removed" 1 "$(calls_on 'image rm ail/supabase-multitenant:0123456789ab')"
SMT_AIL_DATA="$MISS" STUB_OWNERS="$MISS" run down
eq "missing dir, labelled: plain down stops its tenant" 1 "$(calls_on 'ps -q --filter label=com.docker.compose.project=smoke-9')"
for mode in "" --purge; do
  # shellcheck disable=SC2086
  SMT_AIL_DATA="$MISS" run down $mode
  eq "missing dir, no labelled control plane: down $mode fails" 1 "$rc"
  eq "missing dir, no labelled control plane: down $mode names the stack" 1 "$(grep -c 'smoke-9' <<<"$out" | awk '{print ($1>0)}')"
  eq "missing dir, no labelled control plane: down $mode does not touch it" 0 "$(calls_on 'project=smoke-9')"
done
unset STUB_PS

# --- R2#3: up refuses a working tree with uncommitted changes ------------------------------------
DIRTY="$tmp/dirty/data"
echo x >"$REPO/scripts/ail-preview/UNTRACKED.txt"
SMT_AIL_DATA="$DIRTY" run up
eq "up refuses an untracked file" 1 "$rc"
eq "the error says to commit first" 1 "$(grep -c 'uncommitted changes' <<<"$out" || true)"
eq "nothing created for a dirty tree" no "$([ -e "$DIRTY" ] && echo yes || echo no)"
eq "no docker action for a dirty tree" 0 "$(destructive)"
rm -f "$REPO/scripts/ail-preview/UNTRACKED.txt"
printf '# local edit\n' >>"$REPO/scripts/ail-preview/compose.yml"
SMT_AIL_DATA="$DIRTY" run up
eq "up refuses a modified tracked file" 1 "$rc"
eq "nothing created for a modified tracked file" no "$([ -e "$DIRTY" ] && echo yes || echo no)"
gitc checkout -q -- scripts/ail-preview/compose.yml

# --- R2#4: smoke leaves at most its own project, and deletes it when green ----------------------
SM="$tmp/smoke/data"
SMT_AIL_DATA="$SM" run up
printf 'id-old ail-preview-smoke-0 ail-preview-smoke\n' >"$STUB_STATE/projects"   # left by an earlier failed smoke
: >"$STUB_STATE/curl.log"
STUB_CURL=api SMT_AIL_DATA="$SM" run smoke
eq "smoke green against the stub API" 0 "$rc"; [ "$rc" = 0 ] || printf "%s\n" "$out" >&2
eq "smoke deletes a leftover smoke project first" 1 "$(grep -c 'DELETE .*/api/projects/id-old$' "$STUB_STATE/curl.log" || true)"
eq "smoke deletes the project it created" 1 "$(grep -c 'DELETE .*/api/projects/id-1$' "$STUB_STATE/curl.log" || true)"
eq "no smoke project left after a green smoke" "" "$(cat "$STUB_STATE/projects")"
eq "smoke checks the stack is gone" 1 "$(grep -c 'PASS  delete project ail-preview-smoke-1' <<<"$out" || true)"
STUB_CURL=api SMT_AIL_DATA="$SM" run smoke
eq "second smoke green" 0 "$rc"
eq "second smoke leaves nothing either" "" "$(cat "$STUB_STATE/projects")"
STUB_CURL=api SMT_AIL_DATA="$SM" SMT_AIL_SMOKE_KEEP=1 run smoke
eq "SMT_AIL_SMOKE_KEEP=1: smoke green" 0 "$rc"
eq "SMT_AIL_SMOKE_KEEP=1 keeps exactly one project" 1 "$(grep -c . "$STUB_STATE/projects")"
STUB_CURL=api SMT_AIL_DATA="$SM" run smoke
eq "next smoke replaces the kept one" "" "$(cat "$STUB_STATE/projects")"
printf 'id-x other-1 smoke\n' >"$STUB_STATE/projects"   # a user's project that is merely named smoke
STUB_CURL=api SMT_AIL_DATA="$SM" STUB_DELETE_FAIL=1 run smoke
eq "a failed delete makes smoke fail" 1 "$rc"
eq "smoke never deletes a project that is not its own" 0 "$(grep -c 'DELETE .*/api/projects/id-x$' "$STUB_STATE/curl.log" || true)"

# === review round 3 ==============================================================================

# --- R3#1: up called by absolute path builds the script's own checkout, whatever the cwd ---------
own="ail/supabase-multitenant:$(gitc rev-parse --short=12 HEAD)"
built() { grep -c -- "DOCKER build .*-t $1 " "$STUB_LOG" || true; }
CWD="$tmp/cwd/data"
mkdir -p "$tmp/nogit"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$CWD" run_in "$tmp/nogit" up
eq "up from a non-repo cwd succeeds" 0 "$rc"; [ "$rc" = 0 ] || printf "%s\n" "$out" >&2
eq "up from a non-repo cwd builds the script's own HEAD" 1 "$(built "$own")"
OTHER="$tmp/other"
mkdir -p "$OTHER"
git -C "$OTHER" init -q
echo other >"$OTHER/f"
git -C "$OTHER" add -A
git -C "$OTHER" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -qm other
other="ail/supabase-multitenant:$(git -C "$OTHER" rev-parse --short=12 HEAD)"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$CWD" run_in "$OTHER" up
eq "up from another checkout succeeds" 0 "$rc"; [ "$rc" = 0 ] || printf "%s\n" "$out" >&2
eq "up from another checkout builds the script's own HEAD" 1 "$(built "$own")"
eq "up from another checkout never builds that checkout" 0 "$(built "$other")"
echo dirt >"$OTHER/untracked"   # the other checkout's state must not matter either
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$CWD" run_in "$OTHER" up
eq "a dirty other checkout as cwd does not block up" 0 "$rc"
eq "and up still builds the script's own HEAD" 1 "$(built "$own")"
# a checkout whose build script is not executable fails before anything is created
gitc update-index --chmod=-x scripts/ail-build-image.sh
chmod -x "$REPO/scripts/ail-build-image.sh"
gitc commit -qm noexec
NOX="$tmp/nox/data"
STUB_NO_IMAGE=1 SMT_AIL_DATA="$NOX" run_in "$tmp/nogit" up
eq "up refuses a missing/non-executable build script" 1 "$rc"
eq "nothing created when the build script is unusable" no "$([ -e "$NOX" ] && echo yes || echo no)"
eq "no docker action when the build script is unusable" 0 "$(destructive)"
gitc update-index --chmod=+x scripts/ail-build-image.sh
chmod +x "$REPO/scripts/ail-build-image.sh"
gitc commit -qm exec

# === review round 4 ==============================================================================

# --- R4#2: inherited git env (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE; exported to git hooks) ------
own="ail/supabase-multitenant:$(gitc rev-parse --short=12 HEAD)"
okrc() { if { [ "$rc" = 0 ] && [ "$(built "$own")" -ge 1 ]; } || [ "$rc" = 1 ]; then echo ok; else echo bad; fi; }
# a committed victim repo without an origin remote, with its own build script
V="$tmp/victim"
mkdir -p "$V/src" "$V/scripts"
cp "$REPO/scripts/ail-build-image.sh" "$V/scripts/"
echo keep >"$V/src/app.ts"
git -C "$V" init -q
git -C "$V" add -A
git -C "$V" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -qm v
victim="ail/supabase-multitenant:$(git -C "$V" rev-parse --short=12 HEAD)"
vsnap() { (cd "$V" && { git config --local --list; cat .git/info/sparse-checkout 2>/dev/null; find . -path ./.git -prune -o -type f -print | sort; } | sha256sum); }
vbefore=$(vsnap)
: >"$STUB_LOG"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/r4a/data" \
  GIT_DIR="$V/.git" GIT_WORK_TREE="$V" run_in "$tmp/nogit" up
eq "GIT_DIR+GIT_WORK_TREE of another repo: up still succeeds" 0 "$rc"; [ "$rc" = 0 ] || printf "%s\n" "$out" >&2
eq "GIT_DIR+GIT_WORK_TREE of another repo: builds the script's own HEAD" ok "$(okrc)"
eq "GIT_DIR+GIT_WORK_TREE of another repo: never builds that repo" 0 "$(built "$victim")"
eq "the repo named by GIT_DIR is untouched by the core seed (config, sparse-checkout, files)" "$vbefore" "$(vsnap)"
eq "the core is seeded at the pinned core commit, not the env's repo" 1 \
  "$(grep -c "core=v1@$(git -C "$tmp/corerepo" rev-parse --short=12 'v1^{commit}')" <<<"$out" || true)"
# an already seeded core: a second up with a foreign git env must still see the core's own commit
: >"$STUB_LOG"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/r4a/data" \
  GIT_DIR="$V/.git" GIT_WORK_TREE="$V" run_in "$tmp/nogit" up
eq "seeded core + foreign git env: up succeeds (core commit read from the core)" 0 "$rc"; [ "$rc" = 0 ] || printf "%s\n" "$out" >&2
eq "seeded core + foreign git env: never builds that repo" 0 "$(built "$victim")"
eq "seeded core + foreign git env: that repo still untouched" "$vbefore" "$(vsnap)"
# GIT_DIR alone
: >"$STUB_LOG"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/r4b/data" GIT_DIR="$V/.git" run_in "$tmp/nogit" up
eq "GIT_DIR alone: up succeeds on the script's own repo" 0 "$rc"
eq "GIT_DIR alone: never builds that repo" 0 "$(built "$victim")"
# a foreign GIT_INDEX_FILE must not blind the dirty check
echo dirt >"$REPO/dirty-r4"
: >"$STUB_LOG"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/r4c/data" GIT_INDEX_FILE="$V/.git/index" run_in "$tmp/nogit" up
eq "foreign GIT_INDEX_FILE: a dirty tree is still refused" 1 "$rc"
eq "foreign GIT_INDEX_FILE: the refusal names the uncommitted changes" 1 "$(grep -c 'uncommitted changes' <<<"$out" || true)"
eq "foreign GIT_INDEX_FILE: nothing built" 0 "$(grep -c 'DOCKER build' "$STUB_LOG" || true)"
rm -f "$REPO/dirty-r4"

# --- R4#1: a failing git status refuses instead of counting as clean ----------------------------
cp "$REPO/.git/index" "$tmp/index.bak"
printf 'garbage' >"$REPO/.git/index"
: >"$STUB_LOG"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/r4d/data" run_in "$tmp/nogit" up
eq "corrupt index: up refuses" 1 "$rc"
eq "corrupt index: says git status failed" 1 "$(grep -c 'git status failed' <<<"$out" || true)"
eq "corrupt index: nothing created" no "$([ -e "$tmp/r4d/data" ] && echo yes || echo no)"
eq "corrupt index: no docker build" 0 "$(grep -c 'DOCKER build' "$STUB_LOG" || true)"
cp "$tmp/index.bak" "$REPO/.git/index"

# === reviewer attacks (smt-reviewer, rounds 4-5): foreign git env, odd repo paths, bad build output ===
own="ail/supabase-multitenant:$(gitc rev-parse --short=12 HEAD)"
git -C "$OTHER" add -A
git -C "$OTHER" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -qm clean
other="ail/supabase-multitenant:$(git -C "$OTHER" rev-parse --short=12 HEAD)"

# RA1: GIT_DIR/GIT_WORK_TREE of another repo in the env (git hooks export these)
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1/data" GIT_DIR="$OTHER/.git" GIT_WORK_TREE="$OTHER" run_in "$tmp/nogit" up
eq "RA1 GIT_DIR+GIT_WORK_TREE of another repo: never builds it" 0 "$(built "$other")"
eq "RA1 builds own HEAD or refuses" ok "$( if { [ "$rc" = 0 ] && [ "$(built "$own")" = 1 ]; } || [ "$rc" = 1 ]; then echo ok; else echo bad; fi)"

# RA1b: only GIT_DIR
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1b/data" GIT_DIR="$OTHER/.git" run_in "$tmp/nogit" up
eq "RA1b GIT_DIR only: never builds the env's repo" 0 "$(built "$other")"

# RA1c: GIT_DIR+GIT_WORK_TREE of a clean clone of the SAME repo, one commit ahead
CL="$tmp/clone"; git clone -q "$REPO" "$CL"
git -C "$CL" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -q --allow-empty -m ahead
clone="ail/supabase-multitenant:$(git -C "$CL" rev-parse --short=12 HEAD)"
clsnap() { (cd "$CL" && { git config --local --list; cat .git/info/sparse-checkout 2>/dev/null; ls -A; } | sha256sum); }
clbefore=$(clsnap)
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1c/data" GIT_DIR="$CL/.git" GIT_WORK_TREE="$CL" run_in "$tmp/nogit" up
eq "RA1c GIT_DIR+GIT_WORK_TREE of a clone: never builds the clone" 0 "$(built "$clone")"
eq "RA1c the repo named by GIT_DIR is left untouched (config, sparse-checkout, files)" "$clbefore" "$(clsnap)"
[ "$clbefore" = "$(clsnap)" ] || { echo "RA1c clone after up:"; (cd "$CL" && git config --local --get remote.origin.url; ls -A); }
# RA1d: GIT_INDEX_FILE of another repo (exported to every commit hook) must not blind the dirty check
echo dirt >"$REPO/dirty-r4"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1d/data" GIT_INDEX_FILE="$OTHER/.git/index" run_in "$tmp/nogit" up
eq "RA1d foreign GIT_INDEX_FILE: dirty tree still refused" 1 "$rc"
rm -f "$REPO/dirty-r4"
# RA1e: core already seeded by a normal up; second up with GIT_DIR+GIT_WORK_TREE of the clone
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1e/data" run_in "$tmp/nogit" up
eq "RA1e first (normal) up ok" 0 "$rc"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1e/data" GIT_DIR="$CL/.git" GIT_WORK_TREE="$CL" run_in "$tmp/nogit" up
eq "RA1e git env of a clone: never builds the clone" 0 "$(built "$clone")"
eq "RA1e git env of a clone: builds own HEAD or refuses" ok "$( if { [ "$rc" = 0 ] && [ "$(built "$own")" = 1 ]; } || [ "$rc" = 1 ]; then echo ok; else echo bad; fi)"
# RA1f: GIT_DIR+GIT_WORK_TREE of a committed repo WITHOUT an origin remote (e.g. a fresh local repo):
# up must not turn it into a sparse, promisor clone of supabase or touch its working tree.
V="$tmp/victim"; mkdir -p "$V/src" "$V/scripts"; cp "$REPO/scripts/ail-build-image.sh" "$V/scripts/"
echo keep >"$V/src/app.ts"; echo r >"$V/README"
git -C "$V" init -q; git -C "$V" add -A; git -C "$V" -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -qm v
vsnap() { (cd "$V" && { git config --local --list; cat .git/info/sparse-checkout 2>/dev/null; find . -path ./.git -prune -o -type f -print | sort; } | sha256sum); }
vbefore=$(vsnap)
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra1f/data" GIT_DIR="$V/.git" GIT_WORK_TREE="$V" run_in "$tmp/nogit" up
eq "RA1f repo named by GIT_DIR untouched by up (config, sparse-checkout, files)" "$vbefore" "$(vsnap)"
[ "$vbefore" = "$(vsnap)" ] || { echo "RA1f victim after up: remote=$(git -C "$V" config --get remote.origin.url) sparse=$(tr '\n' ' ' <"$V/.git/info/sparse-checkout" 2>/dev/null) files: $(find "$V" -mindepth 1 -maxdepth 1 -printf '%f ')"; }
eq "RA1f never builds the victim repo" 0 "$(built "ail/supabase-multitenant:$(git -C "$V" rev-parse --short=12 HEAD)")"

# RA2: repo path with a space
SP="$tmp/sp ace/repo"; mkdir -p "$(dirname "$SP")"; cp -a "$REPO" "$SP"
P0=$P; P="$SP/scripts/ail-preview/preview.sh"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra2/data" run_in "$tmp/nogit" up
eq "RA2 repo path with a space: up ok" 0 "$rc"

# RA3: preview.sh via a symlink outside the repo
mkdir -p "$tmp/bin2"; ln -sf "$P0" "$tmp/bin2/smt-preview.sh"; P="$tmp/bin2/smt-preview.sh"
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra3/data" run_in "$tmp/nogit" up
eq "RA3 symlinked script: builds own HEAD, or refuses before creating anything" ok "$( if { [ "$rc" = 0 ] && [ "$(built "$own")" = 1 ]; } || { [ "$rc" != 0 ] && [ ! -e "$tmp/ra3/data" ]; }; then echo ok; else echo bad; fi)"
P=$P0

# RA4: build script emits a different tag -> must die before compose up
cp "$REPO/scripts/ail-build-image.sh" "$tmp/bis.bak"
printf '#!/bin/bash\necho ail/supabase-multitenant:deadbeefdead\n' >"$REPO/scripts/ail-build-image.sh"; gitc commit -qam evil
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra4/data" run_in "$tmp/nogit" up
eq "RA4 wrong tag from build script refused" 1 "$rc"
eq "RA4 no compose up with the wrong tag" 0 "$(grep -c 'DOCKER compose .* up' "$STUB_LOG" || true)"

# RA5: build script fails (exit 1) after printing the right tag: pipefail through `| tail -n1`
printf '#!/bin/bash\ngit rev-parse --short=12 HEAD | sed "s|^|ail/supabase-multitenant:|"; exit 1\n' >"$REPO/scripts/ail-build-image.sh"; gitc commit -qam failing
SMT_AIL_HEALTH_WAIT=1 STUB_CURL=api STUB_NO_IMAGE=1 SMT_AIL_DATA="$tmp/ra5/data" run_in "$tmp/nogit" up
eq "RA5 failing build script refused" 1 "$rc"
eq "RA5 no compose up" 0 "$(grep -c 'DOCKER compose .* up' "$STUB_LOG" || true)"
cp "$tmp/bis.bak" "$REPO/scripts/ail-build-image.sh"; gitc commit -qam restore

echo "selftest-cli: $pass passed, $fail failed"
[ "$fail" = 0 ]
