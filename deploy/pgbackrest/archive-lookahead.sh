#!/bin/sh
set -eu

# pgBackRest 2.60 stops look-ahead on any repository error, including when no
# WAL-drop queue limit exists. Preserve delivery to surviving repositories;
# retain upstream early-stop behavior if a drop limit was explicitly configured.
# Upstream acknowledgement/error handling and encryption remain unchanged.
# Exact before/after digests refuse a different source release or fuzzy patch.
source=/src/pgbackrest-2.60.0/src/command/archive/push/push.c
printf '%s  %s\n' 9d1420c48f1cdf70ce4c529a7a90744f12fd5fbf0143926cb6ac9420f09c3fd2 "$source" | sha256sum -c -
awk '
  $0 == "        if (!jobData->errorFound && jobData->walFileIdx < strLstSize(jobData->walFileList))" {
    print "        // Without a drop limit, keep healthy repositories moving after another repository errors."
    print "        // Failed segments remain unacknowledged and are retried when all repositories return."
    print "        if ((!jobData->errorFound || !cfgOptionTest(cfgOptArchivePushQueueMax)) &&"
    print "            jobData->walFileIdx < strLstSize(jobData->walFileList))"
    changed++; next
  }
  $0 == "                if (jobData.errorFound)" {
    print "                if (jobData.errorFound && cfgOptionTest(cfgOptArchivePushQueueMax))"
    changed++; next
  }
  { print }
  END { if (changed != 2) exit 1 }
' "$source" > "$source.milvago"
printf '%s  %s\n' 59e6b64ab3b51435f4984aca0e1d4b5fc8bad4bc27b8f49ea30b5732e459ce9c "$source.milvago" | sha256sum -c -
mv -- "$source.milvago" "$source"
