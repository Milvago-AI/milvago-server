#!/usr/bin/env bash
# Sourced by a release installer after image authentication. The host owns the
# Docker CLI; confined Node helpers never receive a socket or Docker client.

mvb_trusted_parents() {
  local directory=$1 metadata uid mode caller
  caller=$(id -u) || return 1
  while :; do
    [[ -d "$directory" && ! -L "$directory" ]] || return 1
    metadata=$(stat -c '%u:%a' -- "$directory") || return 1
    [[ "$metadata" =~ ^([0-9]+):([0-7]{3,4})$ ]] || return 1
    uid=${BASH_REMATCH[1]}
    mode=$((8#${BASH_REMATCH[2]}))
    [[ "$uid" == 0 || "$uid" == "$caller" ]] || return 1
    # Sticky directories (for example /tmp) protect the next component owned
    # by this user/root. Every component is independently checked on this walk.
    (( (mode & 0022) == 0 || (mode & 01000) != 0 )) || return 1
    [[ "$directory" != / ]] || return 0
    directory=${directory%/*}
    [[ -n "$directory" ]] || directory=/
  done
}

mvb_exec() {
  local seconds=$1
  shift
  timeout --signal=TERM --kill-after=5 "$seconds" "${mvb_engine[@]}" "$@"
}

mvb_owned_cleanup() {
  local name=$1 image=$2 ids inspected
  ids=$(mvb_exec 15 ps -aq --filter "name=^/${name}$" 2>/dev/null) || return 1
  [[ -n "$ids" ]] || return 0
  [[ "$ids" =~ ^[0-9a-f]{12,64}$ ]] || return 1
  inspected=$(mvb_exec 15 inspect --format '{{.Config.Image}}|{{index .Config.Labels "ai.milvago.install.owner"}}' "$ids" 2>/dev/null) || return 1
  [[ "$inspected" == "$image|$mvb_lock" ]] || return 1
  mvb_exec 25 stop --time 15 "$ids" >/dev/null 2>&1 || return 1
  # --rm may have removed the stopped container already.
  ids=$(mvb_exec 15 ps -aq --filter "name=^/${name}$" 2>/dev/null) || return 1
  [[ -n "$ids" ]] || return 0
  inspected=$(mvb_exec 15 inspect --format '{{.Config.Image}}|{{index .Config.Labels "ai.milvago.install.owner"}}|{{.State.Running}}|{{.State.Pid}}' "$ids" 2>/dev/null) || return 1
  [[ "$inspected" == "$image|$mvb_lock|false|0" ]] || return 1
  mvb_exec 15 rm "$ids" >/dev/null 2>&1
}

mvb_node() {
  local module=$1 command=$2 status=0 name asset journal=0 node_image=$mvb_node_image label_owner=${mvb_lock:-acquire} directory
  local -a mounts=() variables=() interactive=() receipt=()
  case "$module:$command" in
    state:acquire|state:configure|state:verify|state:release)
      mounts+=(--mount "type=bind,source=$mvb_state,target=/run/milvago-backup-state") ;;
    input:client-material)
      [[ -n "${mvb_client_file:-}" ]] || return 1
      mounts+=(--mount "type=bind,source=$mvb_client_file,target=/run/milvago-backup-client.json,readonly") ;;
    input:plan-model|input:validate-model) interactive+=(-i) ;;
    input:authentication-script) ;;
    *) return 1 ;;
  esac
  [[ -z "${MILVAGO_BACKUP_GENERATION:-}" ]] || variables+=("MILVAGO_BACKUP_GENERATION=$MILVAGO_BACKUP_GENERATION")
  [[ -z "${mvb_lock:-}" ]] || variables+=("MILVAGO_BACKUP_LOCK=$mvb_lock")
  if [[ "${mvb_native_support_ready:-0}" == 1 ]];then
    [[ "${mvb_native_project:-}" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && "${mvb_native_digest:-}" =~ ^[a-f0-9]{64}$ \
      && ! "$mvb_native_digest" =~ ^0+$ ]] || return 1
    variables+=("MILVAGO_POSTGRES_SUPPORT_PROJECT=$mvb_native_project" "MILVAGO_POSTGRES_SUPPORT_DIGEST=$mvb_native_digest")
  fi
  for asset in backup-install-state.mjs backup-install-input.mjs backup-deployment.mjs pgbackrest-policy.mjs backup-authentication.mjs postgres-native-model.mjs; do
    [[ -f "$mvb_source/scripts/$asset" && ! -L "$mvb_source/scripts/$asset" ]] || return 1
    mounts+=(--mount "type=bind,source=$mvb_source/scripts/$asset,target=/source/scripts/$asset,readonly")
  done
  for asset in postgres-backup-auth-prepare.sh postgres-backup-auth-preflight.sql postgres-backup-auth-check.sql postgres-backup-hba.conf postgres-backup-ident.conf postgres-backup-role.sql; do
    [[ -f "$mvb_source/deploy/$asset" && ! -L "$mvb_source/deploy/$asset" ]] || return 1
    mounts+=(--mount "type=bind,source=$mvb_source/deploy/$asset,target=/source/deploy/$asset,readonly")
  done
  # Acquisition precedes the nonce. Other helpers use an owner-labelled name
  # whose cleanup cannot stop a container belonging to another invocation.
  name="mvb-${mvb_lock:0:20}-node"
  if [[ "$command" == acquire ]]; then name="mvb-acquire-$$-$RANDOM"; fi
  if [[ -n "${mvb_journal_directory:-}" || -n "${mvb_receipts_parent:-}" ]]; then
    declare -F mvb_worker_begin >/dev/null && mvb_worker_journal_guard || return 1
    node_image=$(mvb_exec 15 image inspect --format '{{.Id}}' "$mvb_node_image" 2>/dev/null) || return 1
    mvb_worker_begin "node-$module-$command" "$node_image" none "$(id -u):$(id -g)" || return 1
    journal=1;name=$mvb_task_name;directory=$mvb_task_directory;label_owner=$mvb_task_nonce
    receipt=(--cidfile "$mvb_task_cid_file")
  fi
  local existing
  existing=$(mvb_exec 15 ps -aq --filter "name=^/${name}$" 2>/dev/null) || return 1
  [[ -z "$existing" ]] || return 1
  (
  if [[ "$journal" == 1 ]];then umask 022;fi
  mvb_exec 50 run --rm "${interactive[@]}" "${receipt[@]}" --name "$name" --pull=never --log-driver=none \
    --read-only --network=none --user "$(id -u):$(id -g)" --cap-drop=ALL \
    --security-opt=no-new-privileges --memory=128m --memory-swap=128m --cpus=0.5 --pids-limit=32 \
    --ulimit core=0:0 --ulimit fsize=1048576:1048576 \
    --label "ai.milvago.install.owner=$label_owner" \
    --tmpfs "/scratch:rw,nosuid,nodev,noexec,size=16m,uid=$(id -u),gid=$(id -g)" \
    "${mounts[@]}" --entrypoint=/usr/bin/env "$node_image" -i \
    PATH=/usr/local/bin:/usr/bin:/bin HOME=/scratch TMPDIR=/scratch \
    "MILVAGO_BACKUP_IMAGE=$MILVAGO_BACKUP_IMAGE" "MILVAGO_BACKUP_RUNTIME_ID=$MILVAGO_BACKUP_RUNTIME_ID" \
    "${variables[@]}" timeout 40 node "/source/scripts/backup-install-${module}.mjs" "$command" 2>/dev/null
  ) || status=$?
  if [[ "$journal" == 1 ]];then
    if ! mvb_worker_finish_directory "$directory";then mvb_worker_retain_lock=1;return 1;fi
  elif [[ "$command" != acquire ]]; then
    mvb_owned_cleanup "$name" "$mvb_node_image" || return 1
  fi
  return "$status"
}

mvb_job() {
  local seconds=$1 service=$2 status=0 name="mvb-${mvb_lock:0:20}-job" existing interactive=false
  shift 2
  case "$service" in backup-runtime-install|backup-credentials-check|backup-spool-prepare|backup-client-bootstrap|backup-stanza) ;; *) return 1 ;; esac
  if [[ -n "${mvb_journal_directory:-}" || -n "${mvb_receipts_parent:-}" ]]; then
    declare -F mvb_worker_compose_job >/dev/null || return 1
    mvb_worker_compose_job "$seconds" "$service" "$@";return "$?"
  fi
  [[ "$service" != backup-client-bootstrap ]] || interactive=true
  existing=$(mvb_exec 15 ps -aq --filter "name=^/${name}$" 2>/dev/null) || return 1
  [[ -z "$existing" ]] || return 1
  mvb_exec "$seconds" compose "${mvb_compose[@]}" run --rm -T --interactive="$interactive" --no-deps --pull never \
    --name "$name" --label "ai.milvago.install.owner=$mvb_lock" "$service" "$@" 2>/dev/null || status=$?
  mvb_owned_cleanup "$name" "$MILVAGO_BACKUP_IMAGE" || return 1
  return "$status"
}

mvb_stop_initial_job() {
  local service=$1 ids id ownership state
  case "$service" in backup-initial-cycle|backup-initial-check) ;; *) return 1 ;; esac
  ids=$(mvb_exec 15 compose "${mvb_compose[@]}" ps -a -q "$service" 2>/dev/null) || return 1
  [[ -n "$ids" ]] || return 0
  [[ "$ids" =~ ^[0-9a-f]{12,64}$ ]] || return 1
  ownership=$(mvb_exec 15 inspect --format '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}' "$ids" 2>/dev/null) || return 1
  [[ "$ownership" == "$mvb_project|$service" ]] || return 1
  mvb_exec 35 compose "${mvb_compose[@]}" stop --timeout 15 "$service" >/dev/null 2>&1 || return 1
  state=$(mvb_exec 15 inspect --format '{{.State.Running}}|{{.State.Pid}}' "$ids" 2>/dev/null) || return 1
  [[ "$state" == 'false|0' ]]
}

mvb_initial_job() {
  local service=$1 status=0
  if [[ -n "${mvb_journal_directory:-}" || -n "${mvb_receipts_parent:-}" ]]; then
    declare -F mvb_worker_compose_job >/dev/null || return 1
    mvb_worker_compose_job 43260 "$service";return "$?"
  fi
  mvb_active_job=$service
  mvb_exec 43260 compose "${mvb_compose[@]}" up --no-deps --force-recreate --no-build \
    --exit-code-from "$service" "$service" >/dev/null 2>&1 || status=$?
  mvb_stop_initial_job "$service" || return 1
  mvb_active_job=''
  return "$status"
}

mvb_auth_probe() {
  local user=$1 host=$2 database=$3
  mvb_exec 10 compose "${mvb_compose[@]}" exec -T --user "$user" database \
    /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/18/bin \
    HOME=/tmp LC_ALL=C PGCONNECT_TIMEOUT=3 \
    psql -X -w -qAt -h "$host" -U milvago_backup -d "$database" -c 'SELECT 1' 2>/dev/null
}

# Call only after the release adapter authenticates the pinned backup image.
# Keep the acquired lock until the adapter finishes migrations and API startup.
# Failure leaves pending state and the archive overlay intact.
mvb_prepare() {
  local descriptor plan actual output attempt accepted=0 status=0 value
  local -a lines=() consumers=()
  unset mvb_worker_model_admitted
  [[ -o pipefail ]] || return 1
  [[ "$mvb_authenticated_image" == "$MILVAGO_BACKUP_IMAGE" ]] || return 1
  [[ "$MILVAGO_BACKUP_RUNTIME_ID" =~ ^[0-9a-f]{64}$ && ! "$MILVAGO_BACKUP_RUNTIME_ID" =~ ^0+$ ]] || return 1
  for value in "$mvb_source" "$mvb_state"; do
    [[ "$value" == /* && "$value" != *','* && "$value" != *$'\n'* && "$value" != *$'\r'* \
      && "$(readlink -f -- "$value")" == "$value" && -d "$value" && ! -L "$value" ]] || return 1
    mvb_trusted_parents "$value" || return 1
  done
  if [[ -n "${mvb_receipts_parent:-}" ]]; then
    [[ -z "${mvb_lock:-}" ]] || return 1
    declare -F mvb_worker_journal_open >/dev/null || return 1
    mvb_worker_journal_open "$mvb_receipts_parent" || return 1
    mvb_acquisition_uncertain=1
  fi
  mvb_lock=''
  mvb_active_job=''
  mvb_lock=$(mvb_node state acquire) || return 1
  [[ "$mvb_lock" =~ ^[0-9a-f]{64}$ ]] || return 1
  mvb_acquisition_uncertain=0
  descriptor=$(mvb_node state configure) || return 1
  mapfile -t lines <<< "$descriptor"
  [[ ${#lines[@]} == 2 && "${lines[0]}" =~ ^[0-9a-f]{32}$ && "${lines[1]}" =~ ^(pending|verified)$ ]] || return 1
  export MILVAGO_BACKUP_GENERATION="${lines[0]}" MILVAGO_BACKUP_IMAGE MILVAGO_BACKUP_RUNTIME_ID
  mvb_phase=${lines[1]}
  # Do not persist or print Compose JSON: it includes other services' secrets.
  plan=$(mvb_exec 25 compose "${mvb_compose[@]}" config --format json 2>/dev/null | mvb_node input plan-model) || return 1
  mapfile -t lines <<< "$plan"
  mvb_project=${lines[0]}
  [[ "$mvb_project" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || return 1
  for value in "${lines[@]:1}"; do
    case "$value" in application|identity|maintenance|projector|partitions|migrate|schema-migrate|historical-worker|historical-maintenance|identity-maintenance|exports|backup-scheduler|backup-initial-check|backup-initial-cycle) consumers+=("$value") ;; *) return 1 ;; esac
  done
  mvb_worker_model_admitted=1
  actual=$(mvb_job 40 backup-runtime-install binary-digest) || return 1
  [[ "$actual" == "$MILVAGO_BACKUP_RUNTIME_ID" ]] || return 1
  # Bootstrap input is initialization material, not an implicit rotation request.
  # A verified deployment never reopens it. A pending retry or software upgrade
  # first checks the admitted generation's existing private volume read-only.
  if [[ "$mvb_phase" == verified ]]; then
    mvb_client_file=''
  elif [[ -n "${mvb_client_file:-}" ]]; then
    output=$(mvb_job 45 backup-credentials-check probe-client 2>/dev/null | head -c 65) || return 1
    case "$output" in
      'MILVAGO-BACKUP-CLIENT/1 ready') mvb_client_file='' ;;
      'MILVAGO-BACKUP-CLIENT/1 unavailable') ;;
      *) return 1 ;;
    esac
  fi
  if [[ -n "${mvb_client_file:-}" ]]; then
    [[ "$mvb_phase" == pending ]] || return 1
    [[ "$mvb_client_file" == /* && "$mvb_client_file" != *','* && "$mvb_client_file" != *$'\n'* \
      && "$mvb_client_file" != *$'\r'* && -f "$mvb_client_file" && ! -L "$mvb_client_file" \
      && "$(readlink -f -- "$mvb_client_file")" == "$mvb_client_file" ]] || return 1
    mvb_trusted_parents "${mvb_client_file%/*}" || return 1
    mvb_node input client-material | mvb_job 45 backup-client-bootstrap >/dev/null || return 1
  fi
  mvb_job 45 backup-runtime-install >/dev/null || return 1
  mvb_job 45 backup-credentials-check >/dev/null || return 1
  mvb_job 45 backup-spool-prepare >/dev/null || return 1
  if ((${#consumers[@]})); then
    mvb_exec 150 compose "${mvb_compose[@]}" stop --timeout 120 "${consumers[@]}" >/dev/null 2>&1 || return 1
  fi
  mvb_exec 200 compose "${mvb_compose[@]}" up -d --no-deps --no-build --force-recreate --wait --wait-timeout 180 database >/dev/null 2>&1 || return 1
  mvb_node input authentication-script | mvb_exec 85 compose "${mvb_compose[@]}" exec -T --user 999:999 database \
    /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/18/bin HOME=/tmp LC_ALL=C PGCONNECT_TIMEOUT=3 \
    timeout 75 sh -s >/dev/null 2>&1 || return 1
  for attempt in {1..5}; do
    output=$(mvb_auth_probe 999:999 /var/run/postgresql milvago) && [[ "$output" == 1 ]] && { accepted=1; break; }
    sleep 1
  done
  (( accepted )) || return 1
  for descriptor in '33:33 /var/run/postgresql milvago' '999:999 /var/run/postgresql postgres' '999:999 127.0.0.1 milvago'; do
    read -r -a lines <<< "$descriptor"
    status=0
    output=$(mvb_auth_probe "${lines[@]}") || status=$?
    [[ "$status" == 2 && -z "$output" ]] || return 1
  done
  mvb_job 310 backup-stanza >/dev/null || return 1
  mvb_job 310 backup-stanza --config=/run/pgbackrest/pgbackrest.conf --stanza=milvago check >/dev/null || return 1
  if [[ "$mvb_phase" == pending ]]; then
    mvb_initial_job backup-initial-cycle || return 1
    mvb_initial_job backup-initial-check || return 1
    mvb_node state verify >/dev/null || return 1
  fi
  mvb_exec 40 compose "${mvb_compose[@]}" up -d --no-deps --no-build backup-scheduler >/dev/null 2>&1 || return 1
}

mvb_cleanup() {
  if [[ -n "${mvb_journal_directory:-}" ]]; then
    declare -F mvb_worker_journal_cleanup >/dev/null && mvb_worker_journal_cleanup || return 1
    mvb_worker_journal_quiescent || return 1
    if [[ "${mvb_acquisition_uncertain:-0}" == 1 && ! "${mvb_lock:-}" =~ ^[a-f0-9]{64}$ ]];then return 1;fi
  fi
  if [[ -z "${mvb_lock:-}" ]];then
    [[ -z "${mvb_journal_directory:-}" ]] || mvb_worker_journal_close || return 1
    return 0
  fi
  [[ "$mvb_lock" =~ ^[a-f0-9]{64}$ ]] || return 1
  # Never release serialization while an owned worker may still be running.
  if [[ -n "${mvb_active_job:-}" ]]; then mvb_stop_initial_job "$mvb_active_job" || return 1; fi
  if [[ -z "${mvb_journal_directory:-}" ]];then
    mvb_owned_cleanup "mvb-${mvb_lock:0:20}-node" "$mvb_node_image" || return 1
    mvb_owned_cleanup "mvb-${mvb_lock:0:20}-job" "$MILVAGO_BACKUP_IMAGE" || return 1
  fi
  mvb_node state release >/dev/null || return 1
  mvb_lock=''
  mvb_acquisition_uncertain=0
  if [[ -n "${mvb_journal_directory:-}" ]];then mvb_worker_journal_cleanup && mvb_worker_journal_close || return 1;fi
}
