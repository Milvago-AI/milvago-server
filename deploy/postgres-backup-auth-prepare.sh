#!/bin/sh
# Run as the PostgreSQL OS owner after draining consumers. The staged source
# directory contains public deployment assets, never certificates or passwords.
# Success prepares/reloads files only: role provisioning and real login probes
# are separate prerequisites, and this command never starts an application.
set -eu
umask 077
PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/19/bin
export PATH LC_ALL=C

fail() { printf '%s\n' 'Backup authentication preparation is unavailable.' >&2; exit 1; }
[ "$#" -le 1 ] && [ "$(id -u)" = 999 ] || fail
for tool in psql stat readlink mktemp sha256sum cat wc cmp grep sync mv rm rmdir flock; do
  command -v "$tool" >/dev/null 2>&1 || fail
done
export PGCONNECT_TIMEOUT=5 PGOPTIONS='-c statement_timeout=5000 -c lock_timeout=500'
unset PGSERVICE PGSERVICEFILE PGPASSWORD PGPASSFILE
pg() { psql -X -w -qAt -h /var/run/postgresql -U postgres -d milvago -v ON_ERROR_STOP=1 "$@"; }
assets=${1:-/opt/milvago/backup-auth}
if [ "$#" -eq 1 ]; then
  case "$assets" in /tmp/milvago-backup-auth.*) ;; *) fail ;; esac
  suffix=${assets#/tmp/milvago-backup-auth.}
  case "$suffix" in ''|*[!A-Za-z0-9]*) fail ;; esac
  [ -d "$assets" ] && [ ! -L "$assets" ] && [ "$(readlink -f "$assets")" = "$assets" ] || fail
  [ "$(stat -c %u "$assets")" = 999 ] && [ "$(stat -c %a "$assets")" = 700 ] || fail
fi
data=$(pg -c 'SHOW data_directory' 2>/dev/null) || fail
hba=$(pg -c 'SHOW hba_file' 2>/dev/null) || fail
ident=$(pg -c 'SHOW ident_file' 2>/dev/null) || fail
[ "$data" = /var/lib/postgresql/19/docker ] && [ "$(readlink -f "$data")" = "$data" ] || fail
[ "$hba" = "$data/pg_hba.conf" ] && [ "$ident" = "$data/pg_ident.conf" ] || fail

safe_file() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = 999 ] &&
    [ "$(stat -c %h "$1")" = 1 ] && [ "$(stat -c %s "$1")" -le 262144 ] || return 1
  case "$(stat -c %a "$1")" in 400|440|444|600|640|644) return 0 ;; *) return 1 ;; esac
}
safe_file "$hba" && safe_file "$ident" || fail
lock=$data/.milvago-backup-auth.lock
if [ ! -e "$lock" ] && [ ! -L "$lock" ]; then
  (set -C; : > "$lock") || fail
fi
safe_file "$lock" && [ "$(stat -c %a "$lock")" = 600 ] || fail
exec 9<>"$lock"
flock -n 9 || fail
pg -f "$assets/postgres-backup-auth-preflight.sql" >/dev/null 2>&1 || fail
map_count=$(pg -c "SELECT count(*) FROM pg_catalog.pg_ident_file_mappings WHERE map_name='milvago_backup_os'" 2>/dev/null) || fail
case "$map_count" in 0|1) ;; *) fail ;; esac

work=$(mktemp -d "$data/.milvago-backup-auth.XXXXXXXX") || fail
cleanup() {
  # Only fixed leaves in our verified private staging directory are removed.
  case "$work" in /var/lib/postgresql/19/docker/.milvago-backup-auth.*) ;; *) return ;; esac
  [ "$(readlink -f "$work")" = "$work" ] || return
  rm -f -- "$work/prefix" "$work/hba" "$work/ident"
  rmdir -- "$work" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

digest() {
  digest_line=$(sha256sum "$1") || return 1
  printf '%s' "${digest_line%% *}"
}
old_hba=$(digest "$hba") || fail
old_ident=$(digest "$ident") || fail
{
  printf '%s\n' '# BEGIN MILVAGO BACKUP AUTH v1'
  cat "$assets/postgres-backup-hba.conf"
  printf '%s\n' '# END MILVAGO BACKUP AUTH v1'
} > "$work/prefix"
prefix_size=$(wc -c < "$work/prefix")
change_hba=0
if ! cmp -s -n "$prefix_size" "$work/prefix" "$hba"; then
  if grep -Fq '# BEGIN MILVAGO BACKUP AUTH' "$hba" || grep -Fq '# END MILVAGO BACKUP AUTH' "$hba"; then fail; fi
  cat "$work/prefix" "$hba" > "$work/hba"
  safe_file "$work/hba" || fail
  sync -f "$work/hba" || fail
  change_hba=1
fi
if [ "$map_count" = 0 ]; then
  {
    cat "$ident"
    printf '\n%s\n' '# BEGIN MILVAGO BACKUP AUTH v1'
    cat "$assets/postgres-backup-ident.conf"
    printf '%s\n' '# END MILVAGO BACKUP AUTH v1'
  } > "$work/ident"
  safe_file "$work/ident" || fail
  sync -f "$work/ident" || fail
fi

snapshot() {
  if [ -e "$2" ] || [ -L "$2" ]; then
    safe_file "$2" && [ "$(stat -c %a "$2")" = 600 ] || fail
  else
    (set -C; cat "$1" > "$2") || fail
    sync -f "$2" || fail
  fi
}
# Reject detected edits. Administrators must still fence other file writers;
# the job lock cannot serialize an unrelated editor that ignores it.
safe_file "$hba" && safe_file "$ident" || fail
[ "$(digest "$hba")" = "$old_hba" ] && [ "$(digest "$ident")" = "$old_ident" ] || fail
if [ "$map_count" = 0 ]; then
  snapshot "$ident" "$data/.milvago-backup-original-ident"
  [ "$(digest "$ident")" = "$old_ident" ] || fail
  mv -fT -- "$work/ident" "$ident" || fail
  sync -f "$data" || fail
fi
if [ "$change_hba" = 1 ]; then
  [ "$(digest "$hba")" = "$old_hba" ] || fail
  snapshot "$hba" "$data/.milvago-backup-original-hba"
  mv -fT -- "$work/hba" "$hba" || fail
  sync -f "$data" || fail
fi
pg -f "$assets/postgres-backup-auth-check.sql" >/dev/null 2>&1 || fail
[ "$(pg -c 'SELECT pg_catalog.pg_reload_conf()' 2>/dev/null)" = t ] || fail
