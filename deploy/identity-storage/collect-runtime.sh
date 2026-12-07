#!/bin/sh
set -eu
umask 022

root=${1:-/tmp/identity-runtime}
case "$root" in /tmp/identity-runtime|/scratch/identity-runtime) ;; *) exit 1 ;; esac
test ! -e "$root"
mkdir -p "$root/usr/local/bin" "$root/usr/local/libexec/milvago-identity" "$root/usr/share/milvago" "$root/licenses/debian"
mkdir -m 0700 "$root/.build"
work=$root/.build
files=$root/usr/share/milvago/identity-native-files.sha256
packages=$root/usr/share/milvago/identity-native-packages.tsv
: > "$files"
: > "$packages"

test "$(dpkg-query -W -f='${Version}' libpq5)" = '18.7-1.pgdg13+2'
test "$(dpkg-query -W -f='${Version}' postgresql-client-18)" = '18.7-1.pgdg13+2'
test "$(/usr/local/bin/node --version)" = 'v26.13.0'
sha256sum -c /usr/local/share/milvago/node-libatomic.sha256 >/dev/null
test "$(cat /usr/local/share/milvago/node-libatomic-package.tsv)" = "$(printf 'libatomic1:amd64\t14.2.0-19')"
install -D -m 0644 /usr/local/share/milvago/node-LICENSE "$root/licenses/Node-LICENSE"

record_package() {
  if [ "$1" = /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0 ] || [ "$1" = /usr/lib/x86_64-linux-gnu/libatomic.so.1 ]; then
    cmp -s "$1" /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0
    cat /usr/local/share/milvago/node-libatomic-package.tsv >> "$packages"
    install -D -m 0644 /usr/local/share/milvago/node-libatomic-LICENSE "$root/licenses/debian/libatomic1/copyright"
    return
  fi
  owner=$(dpkg-query -S "$1")
  package=${owner%%: /*}
  case "$package" in ''|*[!a-zA-Z0-9:+.-]*) exit 1 ;; esac
  dpkg-query -W -f='${binary:Package}\t${Version}\n' "$package" >> "$packages"
  package_name=${package%%:*}
  copyright=/usr/share/doc/$package_name/copyright
  test -f "$copyright"
  install -D -m 0644 "$copyright" "$root/licenses/debian/$package_name/copyright"
}

for name in pg_dump psql node; do
  binary=/usr/lib/postgresql/18/bin/$name
  if [ "$name" = node ]; then binary=/usr/local/bin/node; fi
  test -f "$binary" && test ! -L "$binary"
  destination=/usr/local/libexec/milvago-identity/$name
  if [ "$name" = node ]; then destination=/usr/local/bin/node; fi
  install -m 0555 "$binary" "$root$destination"
  digest=$(sha256sum "$binary")
  printf '%s  %s\n' "${digest%% *}" "$destination" >> "$files"
  if [ "$name" != node ]; then record_package "$binary"; fi
  ldd "$binary" > "$work/ldd.txt"
  if grep -q 'not found' "$work/ldd.txt"; then exit 1; fi
  awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' "$work/ldd.txt" >> "$work/libraries.txt"
done
sort -u "$work/libraries.txt" > "$work/unique-libraries.txt"
count=0
while IFS= read -r library; do
  count=$((count + 1))
  test "$count" -le 64
  case "$library" in /lib/*|/lib64/*|/usr/lib/*) ;; *) exit 1 ;; esac
  case "$library" in *'/../'*|*'/./'*|*' '*|*'\'*) exit 1 ;; esac
  resolved=$(readlink -f "$library")
  case "$resolved" in /usr/lib/*|/usr/lib64/*) ;; *) exit 1 ;; esac
  test -f "$resolved"
  case "$library" in
    /lib64/*) destination=/usr/lib64/${library#/lib64/} ;;
    /lib/*) destination=/usr/lib/${library#/lib/} ;;
    *) destination=$library ;;
  esac
  install -D -m 0555 "$resolved" "$root$resolved"
  install -D -m 0555 "$resolved" "$root$destination"
  digest=$(sha256sum "$resolved")
  printf '%s  %s\n' "${digest%% *}" "$resolved" >> "$files"
  printf '%s  %s\n' "${digest%% *}" "$destination" >> "$files"
  record_package "$resolved"
done < "$work/unique-libraries.txt"
test "$count" -gt 0
sort -u "$files" > "$work/files.sorted"
sort -u "$packages" > "$work/packages.sorted"
install -m 0644 "$work/files.sorted" "$files"
install -m 0644 "$work/packages.sorted" "$packages"
rm -f "$work/ldd.txt" "$work/libraries.txt" "$work/unique-libraries.txt" "$work/files.sorted" "$work/packages.sorted"
rmdir "$work"
