#!/usr/bin/env bash
# Source/image authentication and the outer installation fence belong to the
# caller. Public native jobs share the existing private worker journal.

mvn_open() {
  mvn_owned=1
  mvn_owns_journal=0
  if [[ -z "${mvb_journal_directory:-}" ]];then
    mvb_worker_journal_open "$mvn_receipts_parent" || return 1
    mvn_owns_journal=1
  else mvb_worker_journal_guard && mvb_worker_journal_quiescent || return 1;fi
}

mvn_close() {
  mvb_worker_journal_guard && mvb_worker_journal_cleanup || return 1
  if [[ "${mvn_owns_journal:-0}" == 1 ]];then
    mvb_worker_journal_close || return 1
    mvn_owns_journal=0
  fi
  mvn_owned=0
}

mvn_cleanup() {
  [[ "${mvn_owned:-0}" == 1 ]] || return 0
  mvn_attach_cleanup || return 1
  if [[ -n "${mvb_journal_directory:-}" ]];then mvn_close || return 1
  else mvn_owned=0;fi
}

mvn_source_file() {
  local path=$1 maximum=$2 metadata owner mode size
  [[ -f "$path" && ! -L "$path" ]] || return 1
  mvb_trusted_parents "${path%/*}" || return 1
  metadata=$(stat -c '%u:%a:%h:%s' -- "$path") || return 1
  [[ "$metadata" =~ ^([0-9]+):([0-7]{3,4}):1:([0-9]+)$ ]] || return 1
  owner=${BASH_REMATCH[1]};mode=$((8#${BASH_REMATCH[2]}));size=${BASH_REMATCH[3]}
  [[ "$owner" == 0 || "$owner" == "$(id -u)" ]] && (( (mode & 0022) == 0 && size > 0 && size <= maximum ))
}

mvn_node() {
  local operation=$1 asset image task name owner cid=${mvn_cid:-} status=0
  local -a mounts=()
  case "$operation" in created|completed|overlay|project|model) ;; database) cid=$mvn_database_cid ;; *) return 1 ;; esac
  for asset in postgres-native-admission.mjs postgres-native-job.mjs postgres-native-model.mjs recorded-docker-job.mjs;do
    mvn_source_file "$mvn_source/scripts/$asset" 262144 || return 1
    mounts+=(--mount "type=bind,source=$mvn_source/scripts/$asset,target=/source/$asset,readonly")
  done
  image=$(mvb_exec 15 image inspect --format '{{.Id}}' "$mvn_node_image" 2>/dev/null) || return 1
  mvb_worker_begin "native-admission-$operation" "$image" none "$(id -u):$(id -g)" || return 1
  task=$mvb_task_directory;name=$mvb_task_name;owner=$mvb_task_nonce
  (
    umask 022
    mvb_exec 45 run --rm -i --cidfile "$mvb_task_cid_file" --name "$name" --pull=never --log-driver=none \
      --read-only --network=none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
      --memory=128m --memory-swap=128m --cpus=0.5 --pids-limit=32 --ulimit core=0:0 --ulimit fsize=1048576:1048576 \
      --label "ai.milvago.install.owner=$owner" --tmpfs "/scratch:rw,nosuid,nodev,noexec,size=16m,uid=$(id -u),gid=$(id -g)" \
      "${mounts[@]}" --entrypoint=/usr/bin/env "$image" -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/scratch TMPDIR=/scratch \
      "MILVAGO_NATIVE_PROJECT=$mvn_project" "MILVAGO_NATIVE_IMAGE=$mvn_image" "MILVAGO_NATIVE_OPERATION=${mvn_operation:-}" \
      "MILVAGO_NATIVE_NONCE=${mvn_nonce:-}" "MILVAGO_NATIVE_DIGEST=${mvn_digest:-}" "MILVAGO_NATIVE_CID=$cid" \
      "MILVAGO_NATIVE_DATABASE_IMAGE=${mvn_database_image:-}" "MILVAGO_NATIVE_INSTALLATION_ID=${mvn_installation_id:-}" \
      timeout 35 node /source/postgres-native-admission.mjs "$operation" 2>/dev/null
  ) || status=$?
  if ! mvb_worker_finish_directory "$task";then mvb_worker_retain_lock=1;return 1;fi
  return "$status"
}

mvn_expect() {
  local operation=$1 output expected
  expected=$(printf 'MILVAGO-POSTGRES-NATIVE/1 %s\n' "$operation" | od -An -v -tx1) || return 1
  output=$(mvn_node "$operation" | head -c 129 | od -An -v -tx1) || return 1
  [[ "$output" == "$expected" ]]
}

mvn_verify_job() {
  {
    printf '{"containers":'
    mvb_exec 15 inspect "$mvn_cid" 2>/dev/null || return 1
    printf ',"volumes":'
    if [[ "$mvn_operation" == postgres-support-digest ]];then printf '[]'
    else mvb_exec 15 volume inspect "$mvn_volume" 2>/dev/null || return 1;fi
    printf '}\n'
  } | mvn_expect "$1"
}

mvn_attach_cleanup() {
  [[ -n "${mvn_attach_pid:-}" ]] || return 0
  [[ "$mvn_attach_pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -TERM "$mvn_attach_pid" 2>/dev/null || :
  wait "$mvn_attach_pid" 2>/dev/null || :
  mvn_attach_pid=''
}

mvn_attach() {
  local output='' status=0 read_fd write_fd hex offset byte character digest=''
  coproc MVN_CHANNEL { exec timeout --signal=TERM --kill-after=3 35 "${mvb_engine[@]}" start -ai "$mvn_cid" 2>/dev/null; }
  mvn_attach_pid=$MVN_CHANNEL_PID
  exec {read_fd}<&"${MVN_CHANNEL[0]}" || return 1
  exec {write_fd}>&"${MVN_CHANNEL[1]}" || { exec {read_fd}<&-;return 1; }
  printf 'MILVAGO-INSTALL-ACK/1 %s %s\n' "$mvn_nonce" "$mvn_operation" >&"$write_fd" || status=1
  if [[ "$status" == 0 ]];then
    output=$(timeout --signal=TERM --kill-after=3 30 head -c 129 <&"$read_fd" | od -An -v -tx1) || status=1
  fi
  exec {write_fd}>&-;exec {read_fd}<&-
  if [[ "$status" != 0 ]];then mvn_attach_cleanup || return 1
  else wait "$mvn_attach_pid" || status=1;mvn_attach_pid='';fi
  [[ "$status" == 0 ]] || return 1
  hex=${output//[[:space:]]/}
  if [[ "$mvn_operation" == postgres-support-digest ]];then
    [[ "$hex" =~ ^(3[0-9]|6[1-6]){64}0a$ ]] || return 1
    for ((offset=0;offset<128;offset+=2));do
      printf -v byte '\\x%s' "${hex:offset:2}"
      printf -v character '%b' "$byte"
      digest+=$character
    done
    [[ "$digest" =~ ^[a-f0-9]{64}$ && ! "$digest" =~ ^0+$ ]] || return 1
    mvn_digest=$digest
  else [[ -z "$hex" ]] || return 1;fi
}

mvn_job() {
  local operation=$1 task cid_file name status=0 output
  local -a mount=() installation=()
  if [[ -n "${mvn_installation_id:-}" ]];then
    [[ "$mvn_installation_id" =~ ^[a-f0-9]{32}$ && ! "$mvn_installation_id" =~ ^0+$ ]] || return 1
    installation=(--label "ai.milvago.installation.id=$mvn_installation_id")
  fi
  mvn_operation=$operation;mvn_nonce=$(mvb_worker_new_nonce) || return 1
  case "$operation" in postgres-support-digest) ;;
    install-postgres-support|check-postgres-support)
      [[ "$mvn_digest" =~ ^[a-f0-9]{64}$ && ! "$mvn_digest" =~ ^0+$ ]] || return 1
      mvn_volume="${mvn_project}_postgres_native_$mvn_digest"
      mount=(--mount "type=volume,source=$mvn_volume,target=/var/lib/milvago/postgres-support/extension")
      if [[ "$operation" == check-postgres-support ]];then mount[1]+=,readonly,volume-nocopy;fi ;;
    *) return 1 ;;
  esac
  mvb_worker_begin "native-$operation" "$mvn_image" none 999:999 "$mvn_nonce" || return 1
  task=$mvb_task_directory;cid_file=$mvb_task_cid_file;name=$mvb_task_name
  if [[ "$operation" == install-postgres-support ]];then
    output=$(mvb_exec 20 volume create --driver local --label "com.docker.compose.project=$mvn_project" \
      --label com.docker.compose.volume=postgres-native-support --label "ai.milvago.postgres-support=$mvn_digest" \
      "${installation[@]}" "$mvn_volume" 2>/dev/null) || return 1
    [[ "$output" == "$mvn_volume" ]] || return 1
  fi
  (
    umask 022
    mvb_exec 30 create -i --cidfile "$cid_file" --name "$name" --pull=never --workdir=/ \
      --read-only --network=none --ipc=none --cgroupns=private --user=999:999 --cap-drop=ALL --security-opt=no-new-privileges \
      --log-driver=none --restart=no --stop-timeout=15 --memory=64m --memory-swap=64m --cpus=0.5 --pids-limit=16 \
      --ulimit core=0:0 --ulimit fsize=2097152:2097152 --label "ai.milvago.install.owner=$mvn_nonce" \
      --label "com.docker.compose.project=$mvn_project" --label com.docker.compose.service=postgres-native-support \
      --label "ai.milvago.postgres-support=${mvn_digest:-digest}" --label "ai.milvago.job.nonce=$mvn_nonce" \
      "${installation[@]}" "${mount[@]}" --entrypoint=/milvago-backup "$mvn_image" acknowledged-install "$mvn_nonce" "$operation" >/dev/null 2>&1
  ) || return 1
  mvb_worker_cid_regular "$cid_file" || return 1
  mvn_cid=$(< "$cid_file")
  [[ "$mvn_cid" =~ ^[a-f0-9]{64}$ && ! "$mvn_cid" =~ ^0+$ ]] || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$cid_file" "$task" || return 1
  mvn_verify_job created && mvn_attach && mvn_verify_job completed || status=1
  mvn_attach_cleanup || status=1
  if ! mvb_worker_finish_directory "$task";then mvb_worker_retain_lock=1;return 1;fi
  return "$status"
}

mvn_prepare() {
  local actual status=0
  unset mvb_native_support_ready mvb_native_project mvb_native_digest mvn_admitted
  mvn_digest='';mvn_cid='';mvn_attach_pid=''
  [[ -o pipefail && "$mvn_project" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ \
    && "$mvn_image" =~ ^sha256:[a-f0-9]{64}$ && ! "$mvn_image" =~ ^sha256:0+$ \
    && "$mvn_reference" =~ @sha256:[a-f0-9]{64}$ ]] || return 1
  actual=$(mvb_exec 15 image inspect --format '{{.Id}}' "$mvn_reference" 2>/dev/null) || return 1
  [[ "$actual" == "$mvn_image" ]] || return 1
  mvn_open || return 1
  mvn_job postgres-support-digest && mvn_job install-postgres-support && mvn_job check-postgres-support || status=1
  mvn_attach_cleanup || status=1
  mvn_close || status=1
  [[ "$status" == 0 ]] || return 1
  mvb_native_project=$mvn_project;mvb_native_digest=$mvn_digest;mvb_native_support_ready=1
}

mvn_read_project() {
  local output status=0
  local -a lines=()
  mvn_project=''
  mvn_open || return 1
  output=$(native_status=0;{
    printf '{"model":'
    mvb_exec 25 compose "${mvn_compose[@]}" config --format json 2>/dev/null || exit 1
    printf '}\n'
  } | mvn_node project | head -c 129 || native_status=$?;printf '.';exit "$native_status") || status=1
  mvn_close || status=1
  [[ "$status" == 0 && ${#output} -le 129 && "$output" == *$'\n.' ]] || return 1
  output=${output%$'\n.'}
  mapfile -t lines <<< "$output"
  [[ ${#lines[@]} == 2 && "${lines[0]}" == 'MILVAGO-POSTGRES-NATIVE/1 project' \
    && "${lines[1]}" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || return 1
  mvn_project=${lines[1]}
}

mvn_overlay_read() {
  local file=$1 expected=$2 prefix=$3 fields before after actual size links
  [[ -f "$file" && ! -L "$file" && ( "$prefix" == 0 || "$prefix" == 1 ) ]] || return 1
  before=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$file") || return 1
  fields=$(stat -c '%u:%a:%h:%s' -- "$file") || return 1
  [[ "$fields" =~ ^([0-9]+):600:([12]):([0-9]+)$ && "${BASH_REMATCH[1]}" == "$(id -u)" ]] || return 1
  links=${BASH_REMATCH[2]};size=${BASH_REMATCH[3]}
  (( size <= ${#expected} && (prefix == 1 || size == ${#expected}) )) || return 1
  actual=$(head -c 4097 -- "$file" || exit 1;printf '.') || return 1
  [[ "${#actual}" == "$((size+1))" && "$actual" == "${expected:0:size}." ]] || return 1
  mvn_file_key=$(stat -c '%d:%i' -- "$file") || return 1
  after=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$file") || return 1
  [[ "$before" == "$after" ]] || return 1
  mvn_file_identity=$after;mvn_file_links=$links;mvn_file_size=$size
}

mvn_overlay_pair() {
  if [[ -n "$1" && "$1" == "$3" ]];then [[ "$2" == 2 && "$4" == 2 ]]
  else [[ ( "$2" == 0 || "$2" == 1 ) && ( "$4" == 0 || "$4" == 1 ) ]];fi
}

mvn_write_overlay() {
  local directory=$1 output file pending bytes status=0 anchor final_key='' final_links=0 pending_key='' pending_links=0 pending_size=0 pending_identity=''
  unset mvn_overlay
  [[ "${mvb_native_support_ready:-0}" == 1 && "$mvb_native_project" == "$mvn_project" && "$mvb_native_digest" == "$mvn_digest" ]] || return 1
  mvb_worker_directory "$directory" || return 1
  mvn_open || return 1
  output=$(native_status=0;mvn_node overlay </dev/null | head -c 4097 || native_status=$?;printf '.';exit "$native_status") || status=1
  mvn_close || status=1
  [[ "$status" == 0 && ${#output} -lt 4097 && "$output" == *$'\n.' ]] || return 1
  output=${output%.};bytes=${#output}
  file="$directory/compose.postgres-native-$mvn_digest.json"
  pending="$file.pending";anchor=$(stat -c '%d:%i:%u:%g:%a' -- "$directory") || return 1
  if [[ -e "$file" || -L "$file" ]];then
    mvn_overlay_read "$file" "$output" 0 || return 1
    final_key=$mvn_file_key;final_links=$mvn_file_links
  fi
  if [[ -e "$pending" || -L "$pending" ]];then
    mvn_overlay_read "$pending" "$output" 1 || return 1
    pending_key=$mvn_file_key;pending_links=$mvn_file_links;pending_size=$mvn_file_size;pending_identity=$mvn_file_identity
  fi
  mvn_overlay_pair "$final_key" "$final_links" "$pending_key" "$pending_links" || return 1
  if [[ -z "$final_key" ]];then
    mvb_worker_directory "$directory" && [[ "$(stat -c '%d:%i:%u:%g:%a' -- "$directory")" == "$anchor" ]] || return 1
    if [[ -z "$pending_key" ]];then
      (umask 077;set -o noclobber;: > "$pending") || return 1
      mvn_overlay_read "$pending" "$output" 1 || return 1
      pending_identity=$mvn_file_identity;pending_size=$mvn_file_size
    fi
    [[ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$pending")" == "$pending_identity" ]] || return 1
    # Only the known prefix is resumable. Publish the complete, synced file
    # with a no-clobber hard link, keeping the staging name until directory sync.
    printf '%s' "${output:pending_size}" >> "$pending" || return 1
    mvn_overlay_read "$pending" "$output" 0 && [[ "$mvn_file_links" == 1 ]] || return 1
    timeout --signal=TERM --kill-after=2 10 sync -- "$pending" "$directory" || return 1
    if ! timeout --signal=TERM --kill-after=2 10 ln -T -- "$pending" "$file";then
      [[ -e "$file" || -L "$file" ]] || return 1
    fi
    timeout --signal=TERM --kill-after=2 10 sync -- "$directory" || return 1
    mvn_overlay_read "$file" "$output" 0 || return 1
    final_key=$mvn_file_key;final_links=$mvn_file_links
    mvn_overlay_read "$pending" "$output" 0 || return 1
    pending_key=$mvn_file_key;pending_links=$mvn_file_links;pending_identity=$mvn_file_identity
    mvn_overlay_pair "$final_key" "$final_links" "$pending_key" "$pending_links" || return 1
  fi
  mvb_worker_directory "$directory" && [[ "$(stat -c '%d:%i:%u:%g:%a' -- "$directory")" == "$anchor" ]] || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$file" "$directory" || return 1
  if [[ -n "$pending_key" ]];then
    [[ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$pending")" == "$pending_identity" ]] || return 1
    rm -- "$pending" || return 1
    timeout --signal=TERM --kill-after=2 10 sync -- "$directory" || return 1
  fi
  mvn_overlay_read "$file" "$output" 0 && [[ "$mvn_file_links" == 1 ]] || return 1
  mvb_worker_directory "$directory" && [[ "$(stat -c '%d:%i:%u:%g:%a' -- "$directory")" == "$anchor" ]] || return 1
  mvn_overlay=$file
}

mvn_verify_model() {
  local status=0
  [[ "${mvb_native_support_ready:-0}" == 1 ]] || return 1
  mvn_open || return 1
  {
    printf '{"model":'
    mvb_exec 25 compose "${mvn_compose[@]}" config --format json 2>/dev/null || return 1
    printf '}\n'
  } | mvn_expect model || status=1
  mvn_close || status=1
  return "$status"
}

mvn_admit_database() {
  local database=$1 migration=$2 runtime=$3 projector=$4 output expected asset status=0
  unset mvn_admitted
  [[ "${mvb_native_support_ready:-0}" == 1 && "$mvb_native_project" == "$mvn_project" && "$mvb_native_digest" == "$mvn_digest" \
    && "$database" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$migration" =~ ^[a-z_][a-z0-9_]{0,62}$ \
    && "$runtime" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$projector" =~ ^[a-z_][a-z0-9_]{0,62}$ \
    && "$migration" != "$runtime" && "$migration" != "$projector" && "$runtime" != "$projector" ]] || return 1
  asset="$mvn_source/deploy/postgres-native-support.sql";mvn_source_file "$asset" 16384 || return 1
  mvn_database_cid=$(mvb_exec 15 compose "${mvn_compose[@]}" ps --all --quiet database 2>/dev/null) || return 1
  [[ "$mvn_database_cid" =~ ^[a-f0-9]{64}$ && ! "$mvn_database_cid" =~ ^0+$ ]] || return 1
  mvn_database_image=$(mvb_exec 15 image inspect --format '{{.Id}}' 'postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e' 2>/dev/null) || return 1
  mvn_open || return 1
  {
    printf '{"model":'
    mvb_exec 25 compose "${mvn_compose[@]}" config --format json 2>/dev/null || return 1
    printf ',"containers":'
    mvb_exec 15 inspect "$mvn_database_cid" 2>/dev/null || return 1
    printf '}\n'
  } | mvn_expect database || status=1
  if [[ "$status" == 0 ]];then
    expected=$(printf 'milvago-native-support-ready\n' | od -An -v -tx1) || status=1
    output=$({ cat -- "$asset" || exit 1;printf "\nSELECT 'milvago-native-support-ready';\n"; } | \
      mvb_exec 35 exec -i "$mvn_database_cid" sh -c '
set -eu
PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=5 exec /usr/lib/postgresql/19/bin/psql -X -w -h 127.0.0.1 -U postgres -d "$1" -qAt \
  -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate --set=milvago_native_managed=true --set=milvago_native_migration_role="$2" \
  --set=milvago_native_runtime_role="$3" --set=milvago_native_projector_role="$4"
' postgres-native-admission "$database" "$migration" "$runtime" "$projector" 2>/dev/null | head -c 129 | od -An -v -tx1) || status=1
    [[ "$output" == "$expected" ]] || status=1
  fi
  mvn_close || status=1
  [[ "$status" == 0 ]] || return 1
  mvn_admitted=1
}
