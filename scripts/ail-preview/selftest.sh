#!/usr/bin/env bash
# Unit tests for lib.sh (no Docker, no network): bash scripts/ail-preview/selftest.sh
# SC2016: attack strings are literal on purpose. SC2030/SC2031: HOME is changed only inside
# subshells on purpose, so the outer tests keep the real one.
# shellcheck disable=SC2016,SC2030,SC2031
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
. "$HERE/lib.sh"

pass=0
fail=0
eq() { # eq <name> <expected> <actual>
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf 'FAIL %s\n  want: %q\n  got:  %q\n' "$1" "$2" "$3"; fi
}
ok() { if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL expected success: $*"; fi; }
no() { if "$@" >/dev/null 2>&1; then fail=$((fail + 1)); echo "FAIL expected refusal: $*"; else pass=$((pass + 1)); fi; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ail-preview-selftest.XXXXXX")
tmp=$(realpath -- "$tmp")
holder=""
cleanup() {
  [ -z "$holder" ] || kill "$holder" 2>/dev/null || true
  # everything below lives under a mktemp dir this script created
  case "$tmp" in */ail-preview-selftest.??????) rm -rf -- "$tmp" ;; esac
}
trap cleanup EXIT

# --- compose_images ---------------------------------------------------------------------------
cat >"$tmp/compose.yml" <<'YAML'
name: supabase
services:
  studio:
    image: supabase/studio:2026.12.21-sha-0ceff90
  api-gw:
    image: "envoyproxy/envoy:v1.39.6"
  auth:
    image: 'supabase/gotrue:v2.200.0'   # trailing comment
  storage:
    image: supabase/storage-api:v1.112.8
  storage2:
    image: supabase/storage-api:v1.112.8
  custom:
    image: ${CUSTOM_IMAGE:-foo/bar:1}
  imgproxy:
    image: ghcr.io/imgproxy/imgproxy:v4.0.25
    environment:
      NOTE: "image: not/an-image:1"
YAML
eq "compose_images: literal images, dedup, order, quotes, comments; skips \${...}" \
  "supabase/studio:2026.12.21-sha-0ceff90
envoyproxy/envoy:v1.39.6
supabase/gotrue:v2.200.0
supabase/storage-api:v1.112.8
ghcr.io/imgproxy/imgproxy:v4.0.25" "$(compose_images "$tmp/compose.yml")"

# --- tenant_projects --------------------------------------------------------------------------
D=/srv/smt-ail-preview
input=$(printf '%s\t%s\n' \
  smt-ail /home/x/repo/scripts/ail-preview \
  smoke-1797 "$D/projects/smoke-1797/docker" \
  smoke-1797 "$D/projects/smoke-1797/docker" \
  tms-prod-1797963665587 /home/lasse/.hermes/profiles/lasse/cache/scratch/smt-run/data/projects/tms-prod-1797963665587/docker \
  lookalike /srv/smt-ail-preview-other/projects/x/docker \
  bare "$D/projects/" \
  "" "")
eq "tenant_projects: only stacks under <data>/projects/, deduped" "smoke-1797" "$(tenant_projects "$D" <<<"$input")"
eq "tenant_projects: trailing slash on data dir" "smoke-1797" "$(tenant_projects "$D/" <<<"$input")"
no tenant_projects ""
# A folder under <data>/projects/ names a candidate, but a project that has ANY container outside
# <data>/projects/ belongs to someone else and is never returned (review W0-3 #3: a copied or
# hand-made folder named like a live stack must not get that stack removed).
eq "tenant_projects: folder-only candidate without containers elsewhere" "smoke-1797
orphan-1" "$(tenant_projects "$D" orphan-1 <<<"$input")"
eq "tenant_projects: folder named like a foreign live stack is dropped" "smoke-1797" \
  "$(tenant_projects "$D" tms-prod-1797963665587 <<<"$input")"
mixed=$(printf '%s\t%s\n' smoke-1797 "$D/projects/smoke-1797/docker" smoke-1797 /elsewhere/docker)
eq "tenant_projects: project with one container outside the prefix is dropped" "" \
  "$(tenant_projects "$D" <<<"$mixed")"
nowd=$(printf '%s\t%s\n' smoke-1797 "$D/projects/smoke-1797/docker" smoke-1797 "")
eq "tenant_projects: a container without a working dir counts as foreign" "" \
  "$(tenant_projects "$D" <<<"$nowd")"
eq "tenant_projects: bad folder names are ignored" "smoke-1797" \
  "$(tenant_projects "$D" '../x' 'A' '-rf' $'a\nb' '' <<<"$input")"
eq "tenant_projects: the control plane's own project name is never a tenant" "" \
  "$(tenant_projects "$D" smt-ail <<<"")"

# --- foreign_owners: control-plane objects labelled with another data dir (review W0-3 #3) ----
eq "foreign_owners: all ours" "" "$(printf 'a\t%s\nb\t%s\n' "$D" "$D" | foreign_owners "$D")"
eq "foreign_owners: other data dir and unlabelled are foreign" "/srv/other
<none>" "$(printf 'a\t%s\nb\t/srv/other\nc\t\nd\t/srv/other\n' "$D" | foreign_owners "$D")"
eq "foreign_owners: a single unlabelled object is foreign" "<none>" "$(printf 'smt-ail_pgdata\t\n' | foreign_owners "$D")"
eq "foreign_owners: no objects" "" "$(foreign_owners "$D" <<<"")"
eq "foreign_owners: no objects (empty stdin)" "" "$(foreign_owners "$D" </dev/null)"

# --- resolve_data_dir: absolute, canonical, safe charset (review W0-3 #2) --------------------
eq "resolve_data_dir: // collapses" "$tmp/x" "$(resolve_data_dir "$tmp//x//")"
eq "resolve_data_dir: /. collapses" "$tmp/x" "$(resolve_data_dir "$tmp/x/.")"
eq "resolve_data_dir: .. resolves" "$tmp/x" "$(resolve_data_dir "$tmp/x/y/..")"
mkdir -p "$tmp/real"; ln -s "$tmp/real" "$tmp/link"
eq "resolve_data_dir: symlink resolves to its target" "$tmp/real/d" "$(resolve_data_dir "$tmp/link/d")"
no resolve_data_dir relative/path
no resolve_data_dir ""
no resolve_data_dir $'/tmp/a\nSMT_AIL_PANEL_IMAGE=evil'
no resolve_data_dir "/tmp/a:/etc"     # would split the compose bind mount
no resolve_data_dir '/tmp/a b'
no resolve_data_dir '/tmp/$(id)'

# --- check_purge_target -----------------------------------------------------------------------
mkdir -p "$tmp/marked" "$tmp/unmarked" "$tmp/smt-run" "$tmp/markdir/$SMT_AIL_MARKER"
: >"$tmp/marked/$SMT_AIL_MARKER"
: >"$tmp/smt-run/$SMT_AIL_MARKER"
ok check_purge_target "$tmp/marked"
ok check_purge_target "$tmp/marked/"
no check_purge_target "$tmp/unmarked"
no check_purge_target "$tmp/markdir"   # marker must be a regular file
no check_purge_target relative/path
no check_purge_target /
no check_purge_target "$HOME"
no check_purge_target "$(dirname "$HOME")"
no check_purge_target "$tmp/smt-run"  # marked, but the live preview name is never purged
no check_purge_target /home/lasse/.hermes/profiles/lasse/cache/scratch/smt-run/data
# non-canonical spellings of $HOME, its parents and smt-run are refused, never resolved to a
# "marker test only" decision (review W0-3 #2)
for d in "$HOME//" "$HOME/." "$HOME/x/.." "$(dirname "$HOME")//$(basename "$HOME")" "$tmp/marked//" \
  "$tmp/marked/." "$tmp/marked/sub/.." "$tmp/smt-run/." "$tmp/link"; do
  no check_purge_target "$d"
done
# the same rules hold when $HOME itself is spelled oddly
( HOME="$HOME//"; no check_purge_target "$(dirname "$HOME")"; echo "$pass $fail" >"$tmp/sub.counts" )
read -r pass fail <"$tmp/sub.counts"
# a marked dir that is an ancestor of $HOME is still refused
fakehome="$tmp/fh/home/u"; mkdir -p "$fakehome"; : >"$tmp/fh/$SMT_AIL_MARKER"
( HOME=$fakehome; no check_purge_target "$tmp/fh"; echo "$pass $fail" >"$tmp/sub.counts" )
read -r pass fail <"$tmp/sub.counts"

# --- claim_data_dir: the marker only goes into a dir up created or found empty (review #1) ----
ok claim_data_dir "$tmp/new/data"
eq "claim_data_dir: creates dir + marker" "yes" "$([ -f "$tmp/new/data/$SMT_AIL_MARKER" ] && echo yes)"
ok claim_data_dir "$tmp/new/data"   # already ours: idempotent
mkdir -p "$tmp/empty"
ok claim_data_dir "$tmp/empty"
eq "claim_data_dir: stamps an empty dir" "yes" "$([ -f "$tmp/empty/$SMT_AIL_MARKER" ] && echo yes)"
mkdir -p "$tmp/precious/src"; echo keep >"$tmp/precious/src/important.ts"
no claim_data_dir "$tmp/precious"
eq "claim_data_dir: refuses a non-empty unmarked dir and leaves it untouched" "src" \
  "$(ls -A "$tmp/precious")"
mkdir -p "$tmp/dotonly"; : >"$tmp/dotonly/.env"
no claim_data_dir "$tmp/dotonly"   # hidden files count as content
eq "claim_data_dir: no marker added to a refused dir" ".env" "$(ls -A "$tmp/dotonly")"
: >"$tmp/afile"
no claim_data_dir "$tmp/afile"
no claim_data_dir "$tmp/smt-run/data"
no claim_data_dir "$HOME"
no claim_data_dir "$HOME//"
no claim_data_dir /
no claim_data_dir "$tmp/new/data/."   # non-canonical: caller must resolve first

# --- validators (review W0-3 #5): nothing with a newline or shell/env syntax gets through -----
ok valid_base_domain 127-0-0-1.sslip.io
ok valid_base_domain preview.example.test
no valid_base_domain ""
no valid_base_domain $'x.test\nSMT_AIL_PANEL_IMAGE=evil/image:1'
no valid_base_domain 'x.test:1'
no valid_base_domain 'X.TEST'
no valid_base_domain '-x.test'
no valid_base_domain 'x..test'
no valid_base_domain 'x.test.'
no valid_base_domain '{$HOME}'
no valid_base_domain "$(printf 'a%.0s' $(seq 1 254))"
ok valid_core_ref self-hosted/v0.8.7
ok valid_core_ref v1.2.3
ok valid_core_ref cb36bb53949a2f30f4d1b2b4c1f7a9e1d2c3b4a5
no valid_core_ref ""
no valid_core_ref $'v1\nSMT_AIL_PANEL_IMAGE=evil/image:1'
no valid_core_ref '--upload-pack=touch /tmp/pwned'
no valid_core_ref 'a..b'
no valid_core_ref 'a//b'
no valid_core_ref 'a/'
no valid_core_ref 'x.lock'
no valid_core_ref 'a b'
no valid_core_ref 'a~1'
no valid_core_ref 'a^{}'
ok valid_repo_url https://github.com/supabase/supabase
ok valid_repo_url /srv/mirror/supabase.git
no valid_repo_url ""
no valid_repo_url '--upload-pack=touch /tmp/pwned'
no valid_repo_url 'ext::sh -c id'
no valid_repo_url $'https://x\ny'
no valid_repo_url 'http://insecure.example/x'

# --- take_lock (review W0-3 #4): the script holds the lock itself ----------------------------
L="$tmp/preview.lock"
eq "take_lock: free lock is taken" "0" "$(bash -c '. "$1"; take_lock "$2" 2; echo $?' _ "$HERE/lib.sh" "$L" 2>/dev/null)"
eq "take_lock: lock held by an outer 'flock FILE cmd' is reused, no deadlock" "0" \
  "$(timeout 10 flock "$L" bash -c '. "$1"; take_lock "$2" 2; echo $?' _ "$HERE/lib.sh" "$L" 2>/dev/null)"
( exec 8>>"$L"; flock 8; exec sleep 30 ) &
holder=$!
for _ in $(seq 1 50); do flock -n "$L" true 2>/dev/null || break; sleep 0.1; done
rc=0; bash -c '. "$1"; take_lock "$2" 1' _ "$HERE/lib.sh" "$L" 2>/dev/null || rc=$?
eq "take_lock: someone else holds it -> refused after the wait" "1" "$rc"
rc=0; timeout 10 flock -o "$tmp/other.lock" bash -c '. "$1"; take_lock "$2" 1' _ "$HERE/lib.sh" "$L" 2>/dev/null || rc=$?
eq "take_lock: an outer lock on a DIFFERENT file does not count" "1" "$rc"
kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; holder=""
eq "take_lock: free again after the holder exits" "0" "$(bash -c '. "$1"; take_lock "$2" 2; echo $?' _ "$HERE/lib.sh" "$L" 2>/dev/null)"

# --- seed_core: atomic, pinned, a broken core is refused with a hint (review W0-3 #6) --------
R="$tmp/corerepo"
mkdir -p "$R/docker/volumes/api/envoy"
printf 'services:\n  a:\n    image: busybox:1\n' >"$R/docker/docker-compose.yml"
: >"$R/docker/volumes/api/envoy/lds.template.yaml"
echo other >"$R/README"
git -C "$R" init -q
git -C "$R" add -A
git -C "$R" -c user.email=t@t -c user.name=t commit -qm one
git -C "$R" tag v1
v1=$(git -C "$R" rev-parse HEAD)
git -C "$R" -c user.email=t@t -c user.name=t commit -q --allow-empty -m two
git -C "$R" tag v2
C="$tmp/seed/core"; mkdir -p "$tmp/seed"
eq "seed_core: fresh seed prints the pinned commit" "$v1" "$(seed_core "$C" "$R" v1 2>/dev/null | tail -n1)"
eq "seed_core: docker/ tree checked out" "yes" "$([ -f "$C/docker/docker-compose.yml" ] && echo yes)"
eq "seed_core: re-run at the same ref is a no-op" "$v1" "$(seed_core "$C" "$R" v1 2>/dev/null | tail -n1)"
no seed_core "$C" "$R" v2   # different pin: refuse, don't silently mix
eq "seed_core: refused re-pin leaves core at the old commit" "$v1" "$(git -C "$C" rev-parse HEAD)"
no seed_core "$tmp/seed/missing" "$R" no-such-tag
no seed_core "$tmp/seed/badsha" "$R" 0123456789abcdef0123456789abcdef01234567
eq "seed_core: a failed fetch leaves no core and no temp dir behind" "core" "$(ls -A "$tmp/seed")"
# killed half-way (git init done, nothing fetched): refused with a pointer, not a raw git fatal
H="$tmp/half/core"; mkdir -p "$H"; git init -q "$H"
out=$(seed_core "$H" "$R" v1 2>&1) && rc=0 || rc=$?
eq "seed_core: half-seeded core refused" "1" "$rc"
eq "seed_core: half-seeded core error points at down --purge" "yes" \
  "$(grep -q 'down --purge' <<<"$out" && ! grep -q '^fatal' <<<"$out" && echo yes)"
# a stale temp dir from a killed seed is cleaned up by the next seed
mkdir -p "$tmp/stale/.core.tmp.abc123/.git"
eq "seed_core: seeds next to a stale temp dir" "$v1" "$(seed_core "$tmp/stale/core" "$R" v1 2>/dev/null | tail -n1)"
eq "seed_core: stale temp dir removed" "core" "$(ls -A "$tmp/stale")"

# --- small helpers ----------------------------------------------------------------------------
eq "panel_image_for" "ail/supabase-multitenant:0123456789ab" "$(panel_image_for 0123456789ab)"
eq "studio_host_for" "smoke-1797-studio.127-0-0-1.sslip.io" "$(studio_host_for smoke-1797 127-0-0-1.sslip.io)"
ok is_login_redirect 307 "https://smoke-studio.127-0-0-1.sslip.io:3543/auth/login?next=%2F"
no is_login_redirect 302 "https://x/auth/login"
no is_login_redirect 307 "https://x/gateway/studio/smoke"
no is_login_redirect 200 ""

eq "unhealthy_containers: healthy, no-healthcheck and running pass" "" \
  "$(printf '/a running healthy\n/b running none\n' | unhealthy_containers)"
eq "unhealthy_containers: reports stopped, unhealthy, starting" "b:exited
c:unhealthy
d:starting" "$(printf '/a running healthy\n/b exited none\n/c running unhealthy\n/d running starting\n' | unhealthy_containers)"

# --- pins stay in step with the panel ---------------------------------------------------------
# lib.sh names the panel pin it was checked against; a bump of DEFAULT_CORE_REF must revisit
# SMT_AIL_DEFAULT_CORE_REF (same docker/ tree), so this fails until lib.sh is updated with it.
panel_pin=$(sed -nE "s/^export const DEFAULT_CORE_REF = '([0-9a-f]{40})'.*/\1/p" "$HERE/../../src/lib/core-seed.ts")
eq "panel DEFAULT_CORE_REF is the one lib.sh was matched to" "cb36bb53949a" "${panel_pin:0:12}"
rc=0; grep -q "cb36bb53949a" "$HERE/lib.sh" || rc=$?; eq "lib.sh records the panel pin" 0 "$rc"

echo "selftest: $pass passed, $fail failed"
[ "$fail" = 0 ]
