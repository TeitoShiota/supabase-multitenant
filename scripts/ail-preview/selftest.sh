#!/usr/bin/env bash
# Unit tests for lib.sh (no Docker, no network): bash scripts/ail-preview/selftest.sh
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
. "$HERE/lib.sh"

pass=0
fail=0
eq() { # eq <name> <expected> <actual>
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf 'FAIL %s\n  want: %q\n  got:  %q\n' "$1" "$2" "$3"; fi
}
ok() { if "$@" >/dev/null; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL expected success: $*"; fi; }
no() { if "$@" >/dev/null; then fail=$((fail + 1)); echo "FAIL expected refusal: $*"; else pass=$((pass + 1)); fi; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ail-preview-selftest.XXXXXX")
trap 'rm -f "$tmp"/compose.yml "$tmp"/marked/.smt-ail-preview "$tmp"/smt-run/.smt-ail-preview; rmdir "$tmp"/marked "$tmp"/unmarked "$tmp"/smt-run "$tmp" 2>/dev/null || true' EXIT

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

# --- check_purge_target -----------------------------------------------------------------------
mkdir -p "$tmp/marked" "$tmp/unmarked" "$tmp/smt-run"
: >"$tmp/marked/$SMT_AIL_MARKER"
: >"$tmp/smt-run/$SMT_AIL_MARKER"
ok check_purge_target "$tmp/marked"
ok check_purge_target "$tmp/marked/"
no check_purge_target "$tmp/unmarked"
no check_purge_target relative/path
no check_purge_target /
no check_purge_target "$HOME"
no check_purge_target "$(dirname "$HOME")"
no check_purge_target "$tmp/smt-run"  # marked, but the live preview name is never purged
no check_purge_target /home/lasse/.hermes/profiles/lasse/cache/scratch/smt-run/data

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
