#!/bin/sh
set -eu

binary=/build/out/pgbackrest
test -f "$binary"
install -d -m 0755 /runtime/usr/local/bin /runtime/usr/share/milvago /runtime/licenses/debian /runtime/etc
install -m 0555 "$binary" /runtime/usr/local/bin/pgbackrest
ldd "$binary" > /tmp/pgbackrest-linked.txt
if grep -q 'not found' /tmp/pgbackrest-linked.txt; then exit 1; fi
awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' /tmp/pgbackrest-linked.txt > /tmp/pgbackrest-libraries.txt
test -s /tmp/pgbackrest-libraries.txt
count=0
while IFS= read -r library; do
  count=$((count + 1))
  test "$count" -le 64
  case "$library" in /lib/*|/lib64/*|/usr/lib/*) ;; *) exit 1 ;; esac
  case "$library" in *'/../'*|*'/./'*|*' '*|*'\\'*) exit 1 ;; esac
  test -f "$library"
  resolved="$(readlink -f "$library")"
  case "$resolved" in /usr/lib/*|/usr/lib64/*) ;; *) exit 1 ;; esac
  # Distroless uses merged-/usr symlinks. Copy canonical paths, never a /lib
  # directory over the base image's symlink.
  cp -L --parents -- "$resolved" /runtime/
  case "$library" in
    /lib64/*) destination="/usr/lib64/${library#/lib64/}" ;;
    /lib/*) destination="/usr/lib/${library#/lib/}" ;;
    *) destination="$library" ;;
  esac
  # Preserve the name requested by the ELF SONAME as well as the real file.
  install -D -m 0755 "$resolved" "/runtime$destination"
  sha256sum "$library" >> /runtime/usr/share/milvago/pgbackrest-runtime-files.sha256
  if test "$resolved" != "$library"; then
    sha256sum "$resolved" >> /runtime/usr/share/milvago/pgbackrest-runtime-files.sha256
  fi
  owner="$(dpkg-query -S "$resolved")"
  package="${owner%%: /*}"
  dpkg-query -W -f='${binary:Package}\t${Version}\n' "$package" >> /runtime/usr/share/milvago/pgbackrest-runtime-packages.tsv
done < /tmp/pgbackrest-libraries.txt
sort -u /runtime/usr/share/milvago/pgbackrest-runtime-packages.tsv > /tmp/runtime-packages.tsv
install -m 0644 /tmp/runtime-packages.tsv /runtime/usr/share/milvago/pgbackrest-runtime-packages.tsv
native_digest="$(sha256sum "$binary")"
printf '%s  /usr/local/bin/pgbackrest\n' "${native_digest%% *}" >> /runtime/usr/share/milvago/pgbackrest-runtime-files.sha256
dpkg-query -W > /runtime/usr/share/milvago/pgbackrest-build-packages.tsv
install -D -m 0644 /src/pgbackrest-2.60.0/LICENSE /runtime/licenses/pgbackrest-LICENSE
install -D -m 0644 /archive-lookahead.sh /runtime/usr/share/milvago/patches/archive-lookahead.sh
for copyright in /usr/share/doc/*/copyright; do
  test -f "$copyright" || continue
  name="$(basename "$(dirname "$copyright")")"
  install -D -m 0644 "$copyright" "/runtime/licenses/debian/$name/copyright"
done
install -m 0644 /tmp/runtime-passwd /runtime/etc/passwd
install -m 0644 /tmp/runtime-group /runtime/etc/group
if ! grep -q '^postgres:' /runtime/etc/passwd; then
  if awk -F: '$3==999 {found=1} END {exit !found}' /runtime/etc/passwd; then exit 1; fi
  printf 'postgres:x:999:999:PostgreSQL:/nonexistent:/sbin/nologin\n' >> /runtime/etc/passwd
fi
if ! grep -q '^postgres:' /runtime/etc/group; then
  if awk -F: '$3==999 {found=1} END {exit !found}' /runtime/etc/group; then exit 1; fi
  printf 'postgres:x:999:\n' >> /runtime/etc/group
fi
install -d -m 0700 -o 65532 -g 65532 /runtime/run/pgbackrest
install -d -m 0700 -o 65532 -g 65532 /runtime/var/lib/pgbackrest
install -d -m 0755 -o 999 -g 999 /runtime/var/lib/milvago/pgbackrest/runtime
install -d -m 0700 -o 999 -g 999 /runtime/var/lib/milvago/pgbackrest/schedule
install -d -m 0700 -o 999 -g 999 /runtime/var/lib/milvago/pgbackrest/client
install -d -m 0700 -o 999 -g 999 /runtime/var/lib/milvago/pgbackrest/spool
