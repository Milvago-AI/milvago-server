#!/usr/bin/env bash
# The adapter authenticates images and source before loading this host driver.
# Docker stays on the host; private database coordinates use only bounded pipes.

mvi_open() {
  mvi_owns_journal=0
  if [[ -z "${mvb_journal_directory:-}" ]];then
    mvb_worker_journal_open "$mvi_receipts_parent" || return 1
    mvi_owns_journal=1
  else
    mvb_worker_journal_guard || return 1
  fi
}

mvi_close() {
  if [[ "${mvi_owns_journal:-0}" == 1 ]];then
    mvb_worker_journal_cleanup && mvb_worker_journal_close || return 1
    mvi_owns_journal=0
  fi
}

mvi_node() {
  local operation=$1 status=0 task node_image
  local -a variables=()
  case "$operation" in image|plan|input|created|completed) ;; *) return 1;;esac
  [[ "$mvi_reference" =~ @sha256:[a-f0-9]{64}$ && "$mvi_commit" =~ ^[a-f0-9]{40}$ ]] || return 1
  node_image=$(mvb_exec 15 image inspect --format '{{.Id}}' "$mvi_node_image" 2>/dev/null) || return 1
  [[ "$node_image" =~ ^sha256:[a-f0-9]{64}$ && ! "$node_image" =~ ^sha256:0+$ ]] || return 1
  variables=("MILVAGO_IDENTITY_REFERENCE=$mvi_reference" "MILVAGO_IDENTITY_SOURCE_COMMIT=$mvi_commit" "MILVAGO_IDENTITY_VERSION=$mvi_version")
  if [[ "$operation" != image ]];then
    variables+=("MILVAGO_IDENTITY_IMAGE_ID=$mvi_image" "MILVAGO_IDENTITY_MODE=$mvi_mode" "MILVAGO_IDENTITY_NONCE=$mvi_nonce")
  fi
  if [[ "$operation" != image && "$operation" != plan ]];then
    variables+=("MILVAGO_IDENTITY_MODEL_SHA256=$mvi_model_sha256")
  fi
  if [[ "$operation" == created || "$operation" == completed ]];then variables+=("MILVAGO_IDENTITY_CID=$mvi_cid");fi
  mvb_worker_begin "identity-admission-$operation" "$node_image" none "$(id -u):$(id -g)" || return 1
  task=$mvb_task_directory
  mvb_exec 45 run --rm -i --cidfile "$mvb_task_cid_file" --name "$mvb_task_name" --pull=never --log-driver=none \
    --read-only --network=none --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
    --memory=256m --memory-swap=256m --cpus=1 --pids-limit=32 --ulimit core=0:0 --ulimit fsize=1048576:1048576 \
    --label "ai.milvago.install.owner=$mvb_task_nonce" \
    --tmpfs "/scratch:rw,nosuid,nodev,noexec,size=16m,uid=$(id -u),gid=$(id -g),mode=0700" \
    --mount "type=bind,source=$mvi_source/scripts,target=/source/scripts,readonly" \
    --entrypoint=/usr/bin/env "$node_image" -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/scratch TMPDIR=/scratch \
    "${variables[@]}" timeout 35 node /source/scripts/identity-install-input.mjs "$operation" 2>/dev/null | head -c 1048577 || status=$?
  if ! mvb_worker_finish_directory "$task";then mvb_worker_retain_lock=1;return 1;fi
  return "$status"
}

mvi_admit_image() {
  local output status=0
  mvi_open || return 1
  output=$(mvb_exec 15 image inspect "$mvi_reference" 2>/dev/null | head -c 1048577 | mvi_node image) || status=1
  if [[ "$status" == 0 ]];then
    local pattern='^[{]"image":"(sha256:[a-f0-9]{64})"[}]$'
    if [[ "$output" =~ $pattern ]];then
      mvi_image=${BASH_REMATCH[1]}
      [[ ! "$mvi_image" =~ ^sha256:0+$ ]] || status=1
    else status=1;fi
  fi
  mvi_close || status=1
  return "$status"
}

mvi_verify() {
  local phase=$1
  {
    printf '{"model":%s,"containers":' "$mvi_model" &&
    mvb_exec 15 inspect "$mvi_cid" 2>/dev/null &&
    printf ',"volumes":' && mvb_exec 15 volume inspect "$mvi_volume" 2>/dev/null && printf '}\n'
  } | mvi_node "$phase" >/dev/null
}

mvi_attach_cleanup() {
  if [[ -n "${mvi_attach_pid:-}" ]];then
    [[ "$mvi_attach_pid" =~ ^[1-9][0-9]*$ ]] || return 1
    kill -TERM "$mvi_attach_pid" 2>/dev/null || :
    wait "$mvi_attach_pid" 2>/dev/null || :
    mvi_attach_pid=''
  fi
}

mvi_attach() {
  local output='' expected status=0 read_fd write_fd
  expected=$(printf '{"identity_storage":"ready"}\n' | od -An -v -tx1) || return 1
  coproc MVI_CHANNEL { exec timeout --signal=TERM --kill-after=5 1855 "${mvb_engine[@]}" start -ai "$mvi_cid" 2>/dev/null; }
  mvi_attach_pid=$MVI_CHANNEL_PID
  exec {read_fd}<&"${MVI_CHANNEL[0]}" || return 1
  exec {write_fd}>&"${MVI_CHANNEL[1]}" || { exec {read_fd}<&-;return 1; }
  if ! printf '%s' "$mvi_model" | mvi_node input >&"$write_fd";then status=1;fi
  if [[ "$status" == 0 ]];then
    # Bash variables discard NUL bytes. Compare a bounded hex representation
    # so a damaged reply cannot become the canonical success frame.
    output=$(timeout --signal=TERM --kill-after=5 1845 head -c 4097 <&"$read_fd" | od -An -v -tx1) || status=1
    [[ "$output" == "$expected" ]] || status=1
  fi
  exec {write_fd}>&-
  exec {read_fd}<&-
  if [[ "$status" != 0 ]];then mvi_attach_cleanup || return 1
  else
    wait "$mvi_attach_pid" || status=1
    mvi_attach_pid=''
  fi
  return "$status"
}

mvi_run_inner() {
  local output expected_service=identity-storage
  local -a lines=()
  [[ "$mvi_mode" == install || "$mvi_mode" == check ]] || return 1
  if [[ "$mvi_mode" == install ]];then expected_service=identity-storage-install;fi
  [[ "$mvi_image" =~ ^sha256:[a-f0-9]{64}$ && ! "$mvi_image" =~ ^sha256:0+$ ]] || return 1
  mvi_model=$(mvb_exec 25 compose "${mvi_compose[@]}" --profile identity-install config --format json 2>/dev/null | head -c 262145) || return 1
  [[ -n "$mvi_model" && ${#mvi_model} -le 262144 ]] || return 1
  mvi_nonce=$(mvb_worker_new_nonce) || return 1
  output=$(printf '%s' "$mvi_model" | mvi_node plan) || return 1
  mapfile -t lines <<< "$output"
  [[ ${#lines[@]} == 8 && "${lines[0]}" == MILVAGO-PUBLIC-IDENTITY/1 \
    && "${lines[1]}" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && "${lines[2]}" == "$expected_service" \
    && "${lines[3]}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ && "${lines[3]}" != host \
    && "${lines[4]}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ \
    && "${lines[5]}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ \
    && "${lines[6]}" =~ ^[a-f0-9]{64}$ && ! "${lines[6]}" =~ ^0+$ \
    && "${lines[7]}" =~ ^[a-f0-9]{64}$ && ! "${lines[7]}" =~ ^0+$ ]] || return 1
  mvi_project=${lines[1]};mvi_service=${lines[2]};mvi_network=${lines[3]};mvi_volume=${lines[4]}
  mvi_volume_key=${lines[5]};mvi_instance=${lines[6]};mvi_model_sha256=${lines[7]}
  output=$(mvb_exec 20 volume create --driver local --label "com.docker.compose.project=$mvi_project" \
    --label "com.docker.compose.volume=$mvi_volume_key" "$mvi_volume" 2>/dev/null) || return 1
  [[ "$output" == "$mvi_volume" ]] || return 1
  mvb_worker_begin "identity-$mvi_mode" "$mvi_image" "$mvi_network" 65532:65532 "$mvi_nonce" || return 1
  mvi_task=$mvb_task_directory;mvi_name=$mvb_task_name;mvi_cid_file=$mvb_task_cid_file
  mvb_exec 30 create -i --cidfile "$mvi_cid_file" --name "$mvi_name" --pull=never --log-driver=none \
    --read-only --network="$mvi_network" --user=65532:65532 --cap-drop=ALL --security-opt=no-new-privileges \
    --memory=256m --memory-swap=256m --cpus=1 --pids-limit=64 --ulimit core=0:0 --ulimit fsize=1048576:1048576 \
    --label "ai.milvago.install.owner=$mvi_nonce" --label "com.docker.compose.project=$mvi_project" \
    --label "com.docker.compose.service=$mvi_service" \
    --tmpfs /scratch:rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700 \
    --mount "type=volume,source=$mvi_volume,target=/state" \
    -e MILVAGO_IDENTITY_SOURCE_HOST=database -e MILVAGO_IDENTITY_TARGET_HOST=identity-database \
    -e "MILVAGO_IDENTITY_INSTANCE=$mvi_instance" "$mvi_image" "$mvi_mode" >/dev/null 2>&1 || return 1
  mvb_worker_cid_regular "$mvi_cid_file" || return 1
  mvi_cid=$(< "$mvi_cid_file")
  [[ "$mvi_cid" =~ ^[a-f0-9]{64}$ && ! "$mvi_cid" =~ ^0+$ ]] || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$mvi_cid_file" "$mvi_task" || return 1
  mvi_verify created || return 1
  mvi_attach || return 1
  mvi_verify completed || return 1
}

mvi_run() {
  local status=0
  mvi_mode=$1;mvi_task='';mvi_attach_pid=''
  mvi_open || return 1
  mvi_run_inner || status=1
  mvi_attach_cleanup || status=1
  if [[ -n "$mvi_task" ]];then
    if ! mvb_worker_finish_directory "$mvi_task";then mvb_worker_retain_lock=1;status=1;fi
  fi
  mvi_model=''
  mvi_close || status=1
  return "$status"
}
