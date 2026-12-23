#!/bin/bash
# Build ail/supabase-multitenant:<short-sha> from a clean checkout of one commit.
#
# Usage: scripts/ail-build-image.sh [<sha-or-ref>]   (default: HEAD of the current checkout)
#
# - Refuses a dirty tree (tracked changes or untracked files) in the repo it is run from.
# - Builds from `git archive <sha>`, never from the working tree, so the image contains exactly
#   the commit and nothing local (no node_modules, .env, scratch files).
# - Prints the image tag on the last line of stdout; everything else goes to stderr.
# - Env: AIL_IMAGE_REPO (default ail/supabase-multitenant), AIL_BUILD_DRY_RUN=1 to skip docker
#   build and only print the tag (used by tests).

# Re-exec under bash when started by zsh/sh/dash; refuse to be sourced.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
if [ "${BASH_SOURCE[0]}" != "$0" ]; then
  echo "run this script, do not source it" >&2
  return 1
fi

set -euo pipefail

IMAGE_REPO="${AIL_IMAGE_REPO:-ail/supabase-multitenant}"
REF="${1:-HEAD}"

case "$REF" in
  -*) echo "ERROR: invalid ref: $REF" >&2; exit 2 ;;
esac

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "ERROR: not inside a git checkout" >&2
  exit 2
}
cd "$REPO_ROOT"

if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
  echo "ERROR: working tree is dirty; commit or stash first (the build must be reproducible from a SHA)" >&2
  git status --short >&2
  exit 1
fi

SHA="$(git rev-parse --verify --quiet "${REF}^{commit}")" || {
  echo "ERROR: cannot resolve '$REF' to a commit" >&2
  exit 2
}
SHORT="$(git rev-parse --short=12 "$SHA")"
TAG="${IMAGE_REPO}:${SHORT}"

if [ "${AIL_BUILD_DRY_RUN:-0}" = "1" ]; then
  echo "$TAG"
  exit 0
fi

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "Building $TAG from commit $SHA" >&2
git archive --format=tar "$SHA" | tar -x -C "$BUILD_DIR"

docker build \
  --label "org.opencontainers.image.revision=$SHA" \
  --label "org.opencontainers.image.source=$(git config --get remote.origin.url 2>/dev/null | sed -E 's#(https?://)[^/@]*@#\1#' || true)" \
  -t "$TAG" \
  "$BUILD_DIR" >&2

echo "$TAG"
