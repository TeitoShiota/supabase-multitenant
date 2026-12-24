#!/usr/bin/env bash
# Restore drill: prove the newest database backup of a project restores, and that what comes back
# has the tables the backup says it holds. Nothing here touches a live tenant: the dump is restored
# into a throw-away Postgres container with no network, which is removed on exit (also on error,
# Ctrl-C and kill).
#
#   scripts/ail-restore-drill.sh --dir <backup dir of one project>      # newest dump in it
#   scripts/ail-restore-drill.sh --file <path>/<slug>_database_<stamp>.dump
#       [--source <running db container>]   also compare with that live database (advisory: it may
#                                           have moved on since the dump, so the diff is reported
#                                           and fails the drill; use it right after a backup)
#
# The drill checks, in order:
#   1. the dump is a regular file whose name is ours; its sha256 manifest (full backups) verifies;
#   2. the roles file (full backups) applies, and pg_restore of the whole dump ends with no error;
#   3. per schema, the number of tables in the restored database equals the number of tables the
#      dump's own table of contents lists (and, with --source, the live database's count).
# Exit 0 = pass, 1 = the drill failed (the reason is the last line), 2 = bad usage.
#
# Docker: starts one container, so it runs under the preview lock (/home/lasse/.hermes/smt-preview.lock,
# override SMT_AIL_LOCK). Either hold it yourself (`flock <lock> scripts/ail-restore-drill.sh ...`)
# or let the script take it (waits SMT_AIL_LOCK_WAIT seconds, default 1800).
# Env: AIL_DRILL_IMAGE (default supabase/postgres:17.6.1.136, the image the tenant ran), AIL_DRILL_READY_WAIT
# (seconds to wait for Postgres, default 180), AIL_DRILL_KEEP=1 (leave the container for inspection).
#
# Never prints dump or roles content (a roles file holds password hashes): only names and counts.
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
# shellcheck source=SCRIPTDIR/ail-preview/lib.sh
. "$HERE/ail-preview/lib.sh"

log() { printf '[ail-restore-drill] %s\n' "$*" >&2; }
fail() { printf '[ail-restore-drill] FAIL: %s\n' "$*" >&2; exit 1; }
usage() { printf '[ail-restore-drill] %s\nusage: %s (--dir <backup dir> | --file <dump>) [--source <db container>]\n' "$*" "$0" >&2; exit 2; }

LOCK=${SMT_AIL_LOCK:-/home/lasse/.hermes/smt-preview.lock}
LOCK_WAIT=${SMT_AIL_LOCK_WAIT:-1800}
IMAGE=${AIL_DRILL_IMAGE:-supabase/postgres:17.6.1.136}
READY_WAIT=${AIL_DRILL_READY_WAIT:-180}

DIR='' FILE='' SOURCE=''
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) [ $# -ge 2 ] || usage "--dir needs a value"; DIR=$2; shift 2 ;;
    --file) [ $# -ge 2 ] || usage "--file needs a value"; FILE=$2; shift 2 ;;
    --source) [ $# -ge 2 ] || usage "--source needs a value"; SOURCE=$2; shift 2 ;;
    -h | --help) usage "restore drill" ;;
    *) usage "unknown argument: $1" ;;
  esac
done
{ [ -n "$DIR" ] && [ -n "$FILE" ]; } && usage "give --dir or --file, not both"
{ [ -z "$DIR" ] && [ -z "$FILE" ]; } && usage "give --dir or --file"

# --- inputs are checked before anything runs ------------------------------------------------------
[[ $LOCK_WAIT =~ ^[0-9]{1,6}$ ]] || usage "SMT_AIL_LOCK_WAIT must be a number of seconds"
[[ $READY_WAIT =~ ^[0-9]{1,5}$ ]] || usage "AIL_DRILL_READY_WAIT must be a number of seconds"
[[ $IMAGE =~ ^[a-z0-9][a-z0-9._/:@-]{0,200}$ ]] || usage "AIL_DRILL_IMAGE is not an image name"
[[ -z $SOURCE || $SOURCE =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || usage "--source is not a container name"
case "$LOCK" in /*) ;; *) usage "SMT_AIL_LOCK must be an absolute path" ;; esac

NAME_RE='^([a-z0-9][a-z0-9_-]{0,199})_database_([0-9]{8}T[0-9]{6}Z)\.dump$'
DB_RE='^[A-Za-z_][A-Za-z0-9_]{0,62}$'

if [ -n "$DIR" ]; then
  [ -d "$DIR" ] && [ ! -L "$DIR" ] || usage "--dir is not a directory: $DIR"
  DIR=$(cd "$DIR" && pwd -P)
  best='' slug=''
  for f in "$DIR"/*; do
    b=${f##*/}
    [[ $b =~ $NAME_RE ]] || continue
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    if [ -n "$slug" ] && [ "${BASH_REMATCH[1]}" != "$slug" ]; then
      usage "$DIR holds dumps of more than one project; point --dir at one project's folder, or use --file"
    fi
    slug=${BASH_REMATCH[1]}
    # The stamp is fixed-width UTC, so the name order is the time order within one project.
    if [ -z "$best" ] || [[ $b > $best ]]; then best=$b; fi
  done
  [ -n "$best" ] || usage "no <slug>_database_<stamp>.dump in $DIR"
  FILE="$DIR/$best"
else
  [ -f "$FILE" ] && [ ! -L "$FILE" ] || usage "--file is not a regular file: $FILE"
  FILE="$(cd "$(dirname "$FILE")" && pwd -P)/$(basename "$FILE")"
  [[ ${FILE##*/} =~ $NAME_RE ]] || usage "the file name is not <slug>_database_<stamp>.dump"
  DIR=${FILE%/*}
fi
DUMP_NAME=${FILE##*/}
[ -s "$FILE" ] || fail "$DUMP_NAME is empty"
MANIFEST="$FILE.sha256"
ROLES="$FILE.roles.sql"
for side in "$MANIFEST" "$ROLES"; do
  [ ! -L "$side" ] || fail "${side##*/} is a symlink"
done

log "dump: $DUMP_NAME ($(stat -c %s "$FILE") bytes)"

# --- 1. the manifest ------------------------------------------------------------------------------
if [ -f "$MANIFEST" ]; then
  seen_dump=0
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    [[ $line =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9][A-Za-z0-9._-]*)$ ]] || fail "the manifest has a line that is not '<sha256>  <file>'"
    want=${BASH_REMATCH[1]} name=${BASH_REMATCH[2]}
    [ "$name" = "$DUMP_NAME" ] || [ "$name" = "$DUMP_NAME.roles.sql" ] || fail "the manifest names a file that is not part of this backup: $name"
    [ -f "$DIR/$name" ] && [ ! -L "$DIR/$name" ] || fail "the manifest lists $name but it is missing"
    got=$(sha256sum -- "$DIR/$name" | cut -d' ' -f1)
    [ "$got" = "$want" ] || fail "sha256 of $name does not match the manifest (the file changed or is damaged)"
    [ "$name" != "$DUMP_NAME" ] || seen_dump=1
    log "sha256 ok: $name"
  done < "$MANIFEST"
  [ "$seen_dump" = 1 ] || fail "the manifest does not list the dump itself"
  [ -s "$ROLES" ] || fail "full backup without its roles file: $DUMP_NAME.roles.sql"
else
  log "WARN: no manifest and no roles file: a partial backup (checksum and roles are not verified)"
  ROLES=''
fi

# --- the lock, then the scratch container ---------------------------------------------------------
take_lock "$LOCK" "$LOCK_WAIT" || fail "could not get the preview lock $LOCK"

NAME="smt-drill-$$-$RANDOM"
cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  if [ "${AIL_DRILL_KEEP:-}" = 1 ]; then
    log "keeping container $NAME (AIL_DRILL_KEEP=1); remove it with: docker rm -fv $NAME"
  else
    docker rm -fv "$NAME" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# The scratch server's own password: random, never printed, never on a command line.
DRILL_PW=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
export DRILL_PW

# The database name travels in the dump's header. A one-shot pg_restore (no server, no network)
# reads it, because pg_cron's CREATE EXTENSION only works in the database named by cron.database_name.
DB=$(docker run -i --rm --network none --entrypoint pg_restore "$IMAGE" -l < "$FILE" 2>/dev/null \
  | sed -n 's/^;[[:space:]]*dbname: *//p' | head -n 1) || true
[[ $DB =~ $DB_RE ]] || fail "could not read a valid database name from the dump header (not a custom-format dump?)"

# --network none: the scratch server needs no one, and no one needs it.
# Postgres gets cron.database_name set to the restored database, or CREATE EXTENSION pg_cron in it fails.
start_args=(--label ail.smt-drill=1 --network none -e DRILL_PW -e POSTGRES_PASSWORD="$DRILL_PW")
psql_admin() { docker exec -i "$NAME" psql -X -U supabase_admin -v ON_ERROR_STOP=1 -tA "$@"; }

wait_ready() {
  local i=0
  until docker exec "$NAME" pg_isready -U supabase_admin -h 127.0.0.1 >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -le "$((READY_WAIT / 2))" ] || fail "scratch Postgres did not become ready in ${READY_WAIT}s"
    sleep 2
  done
}

start_container() {
  local db=$1
  log "starting scratch container $NAME from $IMAGE (no network)"
  docker run -d --name "$NAME" "${start_args[@]}" "$IMAGE" \
    postgres -c config_file=/etc/postgresql/postgresql.conf -c "cron.database_name=$db" >/dev/null \
    || fail "could not start the scratch container"
  wait_ready
}

[[ $DB =~ $DB_RE ]] || fail "the dump names a database that is not a plain identifier"
start_container "$DB"
log "restoring into database $DB"

# --- what the dump says it holds ------------------------------------------------------------------
# One line per table entry: `<id>; <catalog oid> <object oid> TABLE <schema> <name> <owner>`
# ("TABLE DATA" lines are the rows, not tables).
toc=$(docker exec -i "$NAME" pg_restore -l < "$FILE") || fail "pg_restore cannot read $DUMP_NAME (not a custom-format dump, or damaged)"
want_counts=$(printf '%s\n' "$toc" \
  | sed -n -E 's/^[0-9]+; [0-9]+ [0-9]+ TABLE ([^ ]+) [^ ]+ .*$/\1/p' | grep -v '^DATA$' | sort | uniq -c \
  | awk '{print $2 "|" $1}' | sort || true)
[ -n "$want_counts" ] || fail "the dump's table of contents lists no tables: it holds nothing worth restoring"

# --- 2. roles, then the whole dump -----------------------------------------------------------------
if [ -n "$ROLES" ]; then
  # Roles that the image already has report "already exists": expected. Anything else is counted
  # and shown as a number only (the file holds password hashes; its text is never echoed).
  role_out=$(docker exec -i "$NAME" psql -X -U supabase_admin -d postgres -q < "$ROLES" 2>&1 || true)
  role_errors=$(printf '%s\n' "$role_out" | grep -Ec '(^|: )ERROR: ' || true)
  role_other=$(printf '%s\n' "$role_out" | grep -E '(^|: )ERROR: ' | grep -vc 'already exists' || true)
  unset role_out
  log "roles applied (${role_errors} already existed or failed, ${role_other} for another reason)"
  [ "$role_other" = 0 ] || fail "the roles file did not apply cleanly ($role_other statement(s) failed for a reason other than 'already exists')"
fi

if [ "$DB" != postgres ]; then
  psql_admin -d postgres -c "create database \"$DB\" owner supabase_admin template template0" >/dev/null \
    || fail "could not create the scratch database"
fi
if ! docker exec -i "$NAME" pg_restore -U supabase_admin -d "$DB" --clean --if-exists --exit-on-error < "$FILE" 2>"${TMPDIR:-/tmp}/ail-drill-$$.err"; then
  msg=$(tail -n 3 "${TMPDIR:-/tmp}/ail-drill-$$.err" | cut -c1-300)
  rm -f -- "${TMPDIR:-/tmp}/ail-drill-$$.err"
  fail "pg_restore failed: $msg"
fi
rm -f -- "${TMPDIR:-/tmp}/ail-drill-$$.err"
log "pg_restore finished without error"

# --- 3. table counts per schema ---------------------------------------------------------------------
# Tables of extensions (e.g. pg_cron's own) are not in the dump's table list, so they are not counted.
COUNT_SQL="select n.nspname || '|' || count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where c.relkind in ('r','p') and n.nspname !~ '^pg_' and n.nspname <> 'information_schema'
 and not exists (select 1 from pg_depend d where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'e')
 group by n.nspname order by 1"
got_counts=$(psql_admin -d "$DB" -c "$COUNT_SQL" | sort) || fail "could not count tables in the restored database"

compare() { # compare <label> <expected> <actual>
  if [ "$2" = "$3" ]; then return 0; fi
  log "table counts per schema differ: $1 (< expected, > found)"
  diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") | sed -n 's/^\([<>]\) \(.*\)$/    \1 \2/p' >&2 || true
  return 1
}
compare "dump contents vs restored database" "$want_counts" "$got_counts" || fail "the restored database does not match the dump's table of contents"

if [ -n "$SOURCE" ]; then
  src_counts=$(docker exec -i "$SOURCE" psql -X -U supabase_admin -d "$DB" -v ON_ERROR_STOP=1 -tA -c "$COUNT_SQL" | sort) \
    || fail "could not read the table counts of $SOURCE (is it running, and does it hold database $DB?)"
  compare "live database $SOURCE vs restored database" "$src_counts" "$got_counts" \
    || fail "the restored database does not match the live database (tables added or dropped since the dump?)"
  log "live database $SOURCE has the same tables per schema"
fi

schemas=$(printf '%s\n' "$got_counts" | grep -c . || true)
tables=$(printf '%s\n' "$got_counts" | awk -F'|' '{s += $2} END {print s + 0}')
printf '%s\n' "$got_counts" | awk -F'|' '{printf "    %-24s %s tables\n", $1, $2}' >&2
log "NOTE: vault secrets restore as ciphertext; they only decrypt with the source's pgsodium root key (not part of this backup)"
printf 'DRILL PASS: %s restored; %s tables in %s schemas match\n' "$DUMP_NAME" "$tables" "$schemas"
