#!/usr/bin/env bash
# Host-side receipts precede every Docker request. Helpers never mount this
# directory or receive a Docker socket. Missing CID means an unresolved create.

mvb_worker_regular() {
  local file=$1 maximum=$2 fields
  [[ -f "$file" && ! -L "$file" ]] || return 1
  fields=$(stat -c '%u:%a:%h:%s' -- "$file") || return 1
  [[ "$fields" =~ ^([0-9]+):600:1:([0-9]+)$ && "${BASH_REMATCH[1]}" == "$(id -u)" ]] || return 1
  (( BASH_REMATCH[2] > 0 && BASH_REMATCH[2] <= maximum ))
}

mvb_worker_directory() {
  local directory=$1
  [[ "$directory" == /* && "$directory" != *','* && "$directory" != *$'\n'* && "$directory" != *$'\r'* \
    && -d "$directory" && ! -L "$directory" && "$(readlink -f -- "$directory")" == "$directory" \
    && "$(stat -c '%u:%a' -- "$directory")" == "$(id -u):700" ]] || return 1
  mvb_trusted_parents "$directory"
}

# CID is public metadata inside the private task directory. A sudo Docker
# client may own it; a readable, non-writable-by-others receipt avoids chown or
# elevated reads of caller-controlled paths. Intents/owner remain private600.
mvb_worker_cid_regular() {
  local file=$1 fields uid mode
  [[ -f "$file" && ! -L "$file" ]] || return 1
  fields=$(stat -c '%u:%a:%h:%s' -- "$file") || return 1
  [[ "$fields" =~ ^([0-9]+):(600|644):1:(64|65)$ ]] || return 1
  uid=${BASH_REMATCH[1]};mode=${BASH_REMATCH[2]}
  [[ "$uid" == "$(id -u)" || ( "$uid" == 0 && "$mode" == 644 ) ]]
}

mvb_worker_new_nonce() {
  local first second
  read -r first < /proc/sys/kernel/random/uuid || return 1
  read -r second < /proc/sys/kernel/random/uuid || return 1
  first=${first//-/};second=${second//-/}
  [[ "$first$second" =~ ^[a-f0-9]{64}$ && ! "$first$second" =~ ^0+$ ]] || return 1
  printf '%s\n' "$first$second"
}

mvb_worker_journal_guard() {
  local expected before after
  [[ "${mvb_journal_pid:-}" =~ ^[1-9][0-9]*$ && "${mvb_journal_nonce:-}" =~ ^[a-f0-9]{64}$ \
    && ! "$mvb_journal_nonce" =~ ^0+$ && -n "${mvb_journal_directory:-}" ]] || return 1
  mvb_worker_directory "$mvb_journal_directory" || return 1
  [[ "$(stat -c '%d:%i' -- "$mvb_journal_directory")" == "$mvb_journal_identity" ]] || return 1
  mvb_worker_regular "$mvb_journal_directory/owner" 128 || return 1
  expected="$mvb_journal_pid $mvb_journal_nonce"
  before=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$mvb_journal_directory/owner") || return 1
  [[ "$(< "$mvb_journal_directory/owner")" == "$expected" \
    && "$(stat -c '%s' -- "$mvb_journal_directory/owner")" == "$((${#expected}+1))" ]] || return 1
  after=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$mvb_journal_directory/owner") || return 1
  [[ "$before" == "$after" ]]
}

mvb_worker_journal_open() {
  local parent=$1 private_state candidate
  [[ -o pipefail && -z "${mvb_journal_directory:-}" ]] || return 1
  mvb_worker_directory "$parent" || return 1
  candidate="$parent/backup-workers"
  if [[ -n "${mvb_state:-}" ]];then
    private_state=$(readlink -f -- "$mvb_state") || return 1
    [[ "$candidate" != "$private_state" && "$candidate" != "$private_state/"* ]] || return 1
  fi
  mvb_journal_nonce=$(mvb_worker_new_nonce) || return 1
  mvb_journal_pid=$BASHPID
  mvb_journal_directory=$candidate
  mkdir -m 0700 -- "$mvb_journal_directory" || return 1
  mvb_journal_identity=$(stat -c '%d:%i' -- "$mvb_journal_directory") || return 1
  umask 077
  (set -o noclobber; printf '%s %s\n' "$mvb_journal_pid" "$mvb_journal_nonce" > "$mvb_journal_directory/owner") || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$mvb_journal_directory/owner" "$mvb_journal_directory" "$parent"
}

mvb_worker_coordinates() {
  [[ "$1" =~ ^[a-z][a-z0-9-]{0,63}$ && "$2" =~ ^sha256:[a-f0-9]{64}$ && ! "$2" =~ ^sha256:0+$ \
    && "$3" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ && "$3" != host \
    && "$4" =~ ^[0-9]{1,10}:[0-9]{1,10}$ ]]
}

mvb_worker_begin() {
  local phase=$1 image=$2 network=$3 user=$4 record
  [[ $# == 4 || $# == 5 ]] || return 1
  mvb_worker_journal_guard && mvb_worker_coordinates "$phase" "$image" "$network" "$user" || return 1
  if [[ $# == 5 ]];then
    [[ "$5" =~ ^[a-f0-9]{64}$ && ! "$5" =~ ^0+$ ]] || return 1
    mvb_task_nonce=$5
  else
    mvb_task_nonce=$(mvb_worker_new_nonce) || return 1
  fi
  mvb_task_directory="$mvb_journal_directory/task-$mvb_task_nonce"
  mvb_task_name="mvb-$mvb_task_nonce"
  mvb_task_cid_file="$mvb_task_directory/cid"
  mkdir -m 0700 -- "$mvb_task_directory" || return 1
  printf -v record 'schema=1\njournal=%s\nphase=%s\nname=%s\nimage=%s\nnetwork=%s\nuser=%s\nowner=%s' \
    "$mvb_journal_nonce" "$phase" "$mvb_task_name" "$image" "$network" "$user" "$mvb_task_nonce"
  (umask 077; set -o noclobber; printf '%s\n' "$record" > "$mvb_task_directory/intent") || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$mvb_task_directory/intent" "$mvb_task_directory" "$mvb_journal_directory"
}

# Compose's detach acknowledgement is recorded before the waiting Go process
# receives its public ACK frame. Plain Docker run uses this same path as cidfile.
mvb_worker_acknowledge() {
  local cid=$1
  mvb_worker_journal_guard || return 1
  [[ "$cid" =~ ^[a-f0-9]{64}$ && ! "$cid" =~ ^0+$ \
    && "$mvb_task_directory" == "$mvb_journal_directory/task-$mvb_task_nonce" \
    && "$mvb_task_cid_file" == "$mvb_task_directory/cid" ]] || return 1
  mvb_worker_directory "$mvb_task_directory" && mvb_worker_regular "$mvb_task_directory/intent" 1024 || return 1
  (umask 077; set -o noclobber; printf '%s' "$cid" > "$mvb_task_cid_file") || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$mvb_task_cid_file" "$mvb_task_directory"
}

mvb_worker_absent() {
  local ids
  ids=$(mvb_exec 15 ps -aq --no-trunc --filter "id=$1" 2>/dev/null) || return 1
  [[ -z "$ids" ]]
}

mvb_worker_state() {
  local cid=$1 expected=$2 ids actual pid
  unset mvb_task_observed_state
  ids=$(mvb_exec 15 ps -aq --no-trunc --filter "id=$cid" 2>/dev/null) || return 1
  if [[ -z "$ids" ]]; then mvb_task_observed_state=absent;return 0;fi
  [[ "$ids" == "$cid" ]] || return 1
  if ! actual=$(mvb_exec 15 inspect --format '{{.Id}}|{{.Image}}|{{index .Config.Labels "ai.milvago.install.owner"}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.LogConfig.Type}}|{{.Config.User}}|{{.Name}}|{{.State.Running}}|{{.State.Pid}}' "$cid" 2>/dev/null); then
    mvb_worker_absent "$cid" || return 1
    mvb_task_observed_state=absent;return 0
  fi
  if [[ "$actual" == "$cid|$expected|false|0" ]]; then mvb_task_observed_state=stopped;return 0;fi
  if [[ "$actual" =~ \|true\|([1-9][0-9]*)$ ]]; then
    pid=${BASH_REMATCH[1]}
    if [[ "$actual" == "$cid|$expected|true|$pid" ]]; then mvb_task_observed_state=running;return 0;fi
  fi
  return 1
}

mvb_worker_contain() {
  local cid=$1 expected=$2
  mvb_worker_state "$cid" "$expected" || return 1
  [[ "$mvb_task_observed_state" != absent ]] || return 0
  if [[ "$mvb_task_observed_state" == running ]]; then
    mvb_exec 25 stop --time 15 "$cid" >/dev/null 2>&1 || :
    mvb_worker_state "$cid" "$expected" || return 1
    [[ "$mvb_task_observed_state" != absent ]] || return 0
  fi
  [[ "$mvb_task_observed_state" == stopped ]] || return 1
  mvb_exec 15 rm "$cid" >/dev/null 2>&1 || :
  mvb_worker_state "$cid" "$expected" || return 1
  [[ "$mvb_task_observed_state" == absent ]]
}

mvb_worker_finish_directory() {
  local directory=$1 nonce=${1##*/task-} intent cid before after intent_identity cid_identity record expected image network user phase name
  local -a fields=()
  mvb_worker_journal_guard || return 1
  [[ "$nonce" =~ ^[a-f0-9]{64}$ && ! "$nonce" =~ ^0+$ && "$directory" == "$mvb_journal_directory/task-$nonce" ]] || return 1
  mvb_worker_directory "$directory" || return 1
  intent="$directory/intent"
  mvb_worker_regular "$intent" 1024 && mvb_worker_cid_regular "$directory/cid" || return 1
  intent_identity=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$intent") || return 1
  record=$(< "$intent")
  [[ "$(stat -c '%s' -- "$intent")" == "$((${#record}+1))" \
    && "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$intent")" == "$intent_identity" ]] || return 1
  mapfile -t fields <<< "$record"
  [[ ${#fields[@]} == 8 ]] || return 1
  phase=${fields[2]#phase=};name=${fields[3]#name=};image=${fields[4]#image=};network=${fields[5]#network=};user=${fields[6]#user=}
  mvb_worker_coordinates "$phase" "$image" "$network" "$user" || return 1
  printf -v expected 'schema=1\njournal=%s\nphase=%s\nname=%s\nimage=%s\nnetwork=%s\nuser=%s\nowner=%s' \
    "$mvb_journal_nonce" "$phase" "mvb-$nonce" "$image" "$network" "$user" "$nonce"
  [[ "$record" == "$expected" && "$name" == "mvb-$nonce" ]] || return 1
  cid_identity=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$directory/cid") || return 1
  cid=$(< "$directory/cid")
  [[ "$cid" =~ ^[a-f0-9]{64}$ && ! "$cid" =~ ^0+$ \
    && "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$directory/cid")" == "$cid_identity" ]] || return 1
  mvb_worker_contain "$cid" "$image|$nonce|$network|none|$user|/$name" || return 1
  mvb_worker_regular "$intent" 1024 && mvb_worker_cid_regular "$directory/cid" || return 1
  [[ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$intent")" == "$intent_identity" \
    && "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$directory/cid")" == "$cid_identity" \
    && "$(< "$intent")" == "$record" && "$(< "$directory/cid")" == "$cid" ]] || return 1
  # Unknown entries keep the task directory and enclosing installation lock.
  local entry
  for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    [[ "$entry" == "$intent" || "$entry" == "$directory/cid" ]] || return 1
  done
  rm -- "$directory/cid" "$intent" && rmdir -- "$directory" || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$mvb_journal_directory"
}

mvb_worker_journal_cleanup() {
  [[ -n "${mvb_journal_directory:-}" ]] || return 0
  mvb_worker_journal_guard || return 1
  local directory failed=0 count=0
  for directory in "$mvb_journal_directory"/task-*; do
    [[ -e "$directory" || -L "$directory" ]] || continue
    (( ++count <= 128 )) || return 1
    mvb_worker_finish_directory "$directory" || failed=1
  done
  return "$failed"
}

mvb_worker_journal_quiescent() {
  mvb_worker_journal_guard || return 1
  local entry
  for entry in "$mvb_journal_directory"/* "$mvb_journal_directory"/.[!.]* "$mvb_journal_directory"/..?*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    [[ "$entry" == "$mvb_journal_directory/owner" ]] || return 1
  done
}

mvb_worker_journal_close() {
  [[ -n "${mvb_journal_directory:-}" ]] || return 0
  [[ "$BASHPID" == "$mvb_journal_pid" ]] || return 1
  mvb_worker_journal_quiescent || return 1
  local parent=${mvb_journal_directory%/*}
  rm -- "$mvb_journal_directory/owner" && rmdir -- "$mvb_journal_directory" || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$parent" || return 1
  mvb_journal_directory=''
}

mvb_worker_compose_job() {
  local seconds=$1 service=$2 operation image network cid raw status=0 directory nonce name started remaining
  shift 2
  [[ -o pipefail && "${mvb_worker_model_admitted:-0}" == 1 && "$seconds" =~ ^[1-9][0-9]{0,5}$ \
    && "$mvb_project" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && "$mvb_authenticated_image" == "$MILVAGO_BACKUP_IMAGE" \
    && "${mvb_lock:-}" =~ ^[a-f0-9]{64}$ && ! "$mvb_lock" =~ ^0+$ ]] || return 1
  (( seconds <= 43260 )) || return 1
  case "$service:$*" in
    backup-runtime-install:) operation=install-runtime ;;
    backup-runtime-install:binary-digest) [[ $# == 1 ]] || return 1;operation=binary-digest ;;
    backup-client-bootstrap:) operation=materialize-client-volume ;;
    backup-credentials-check:) operation=check-client ;;
    backup-credentials-check:probe-client) [[ $# == 1 ]] || return 1;operation=probe-client ;;
    backup-spool-prepare:) operation=prepare-archive-spool ;;
    backup-initial-cycle:) operation=backup-cycle ;;
    backup-initial-check:) operation=check-initial-backups ;;
    backup-stanza:) operation=stanza-create ;;
    'backup-stanza:--config=/run/pgbackrest/pgbackrest.conf --stanza=milvago check')
      [[ $# == 3 && "$1" == --config=/run/pgbackrest/pgbackrest.conf && "$2" == --stanza=milvago && "$3" == check ]] || return 1
      operation=stanza-check ;;
    *) return 1 ;;
  esac
  if [[ "$operation" != binary-digest && "$operation" != stanza-check && "$operation" != probe-client ]];then [[ $# == 0 ]] || return 1;fi
  mvb_worker_journal_guard || return 1
  image=$(mvb_exec 15 image inspect --format '{{.Id}}' "$MILVAGO_BACKUP_IMAGE" 2>/dev/null) || return 1
  [[ "$image" =~ ^sha256:[a-f0-9]{64}$ && ! "$image" =~ ^sha256:0+$ ]] || return 1
  network=none
  case "$service" in backup-stanza|backup-initial-cycle|backup-initial-check) network="${mvb_project}_backup-egress" ;; esac
  mvb_worker_begin "$service" "$image" "$network" 999:999 || return 1
  directory=$mvb_task_directory;nonce=$mvb_task_nonce;name=$mvb_task_name
  # Detach cannot consume the private upstream pipe. The pinned Go task waits
  # for its nonce/operation frame until the CID receipt has been fsynced.
  cid=$(mvb_exec 25 compose "${mvb_compose[@]}" run --detach -T --interactive=true --no-deps --pull never \
    --name "$name" --label "ai.milvago.install.owner=$nonce" --entrypoint /milvago-backup \
    "$service" acknowledged-install "$nonce" "$operation" </dev/null 2>/dev/null | head -c 129) || status=$?
  if [[ "$status" == 0 ]]; then mvb_worker_acknowledge "$cid" || status=1;fi
  if [[ "$status" == 0 ]]; then
    mvb_worker_state "$cid" "$image|$nonce|$network|none|999:999|/$name" || status=1
    [[ "${mvb_task_observed_state:-}" == running ]] || status=1
  fi
  if [[ "$status" == 0 ]]; then
    started=$SECONDS
    if [[ "$service" == backup-client-bootstrap ]]; then
      { printf 'MILVAGO-INSTALL-ACK/1 %s %s\n' "$nonce" "$operation"; cat; } \
        | mvb_exec "$seconds" attach --sig-proxy=false --detach-keys= "$cid" 2>/dev/null || status=$?
    else
      printf 'MILVAGO-INSTALL-ACK/1 %s %s\n' "$nonce" "$operation" \
        | mvb_exec "$seconds" attach --sig-proxy=false --detach-keys= "$cid" 2>/dev/null || status=$?
    fi
    # A detached/ended client is not successful work. Wait for the actual exit,
    # then verify zero exit/OOM/error and quiescence before containment removes it.
    remaining=$(( seconds - (SECONDS-started) ))
    if [[ "$status" == 0 ]] && (( remaining > 0 )); then
      raw=$(mvb_exec "$remaining" wait "$cid" 2>/dev/null | head -c 33) || status=$?
      [[ "$raw" == 0 ]] || status=1
      if [[ "$status" == 0 ]]; then
        raw=$(mvb_exec 15 inspect --format '{{.State.Running}}|{{.State.Pid}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.Error}}' "$cid" 2>/dev/null) || status=$?
        [[ "$raw" == 'false|0|0|false|' ]] || status=1
      fi
    else status=1;fi
  fi
  if ! mvb_worker_finish_directory "$directory";then mvb_worker_retain_lock=1;return 1;fi
  return "$status"
}
