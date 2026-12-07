#!/bin/sh
set -eu

# CI compiles the same native stages as the shipped backup image, without
# publishing another runtime image or copying the compiler into PostgreSQL.
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
recipe="$root/deploy/pgbackrest/Dockerfile"
[ -f "$recipe" ] && [ ! -L "$recipe" ] || exit 1
awk '
  / AS postgres-headers$/ { if (active || headers) exit 1; active=1; headers++ }
  / AS postgres-support$/ { if (!active || support) exit 1; support++ }
  / AS helper$/ { if (!active || !support) exit 1; active=0; helper++; exit }
  active { print }
  END { if (headers!=1 || support!=1 || helper!=1 || active) exit 1 }
' "$recipe"
printf '\nFROM scratch AS postgres-fixture\nCOPY --from=postgres-support /tmp/postgres-bundle/ /extension/\n'
