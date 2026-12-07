#!/usr/bin/env bash
public_source_worker() {
  local operation=$1 image network=none seconds=55 memory=256m scratch=16m size=4194304 status=0 result task
  local -a mounts=() arguments=()
  case "$operation" in
    download)
      network=bridge;seconds=370;memory=512m;scratch=128m;size=33554432
      mounts+=(--mount "type=bind,source=$stage/source,target=/incoming")
      arguments=(download "$SOURCE_COMMIT" "$SOURCE_FILES" /incoming) ;;
    refresh)
      mounts+=(--mount "type=bind,source=$stage/source,target=/incoming,readonly" --mount "type=bind,source=$root,target=/target")
      arguments=(refresh "$SOURCE_COMMIT" "$SOURCE_FILES" /incoming /target) ;;
    verify)
      mounts+=(--mount "type=bind,source=$root,target=/target,readonly")
      arguments=(verify "$SOURCE_COMMIT" "$SOURCE_FILES" /target) ;;
    *) return 1 ;;
  esac
  [[ -o pipefail && -n "$installer_lock" && -n "$stage" ]] || return 1
  image=$(mvb_exec 15 image inspect --format '{{.Id}}' "$NODE_IMAGE" 2>/dev/null) || return 1
  [[ "$image" =~ ^sha256:[a-f0-9]{64}$ && ! "$image" =~ ^sha256:0+$ ]] || return 1
  mvb_worker_journal_open "$installer_lock" || return 1
  mvb_worker_begin "source-$operation" "$image" "$network" "$(id -u):$(id -g)" || return 1
  task=$mvb_task_directory
  result=$(
    umask 022
    mvb_exec "$seconds" run --rm --cidfile "$mvb_task_cid_file" --name "$mvb_task_name" --pull=never --log-driver=none \
      --read-only --network="$network" --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
      --memory="$memory" --memory-swap="$memory" --cpus=1 --pids-limit=32 --ulimit core=0:0 --ulimit "fsize=$size:$size" \
      --label "ai.milvago.install.owner=$mvb_task_nonce" \
      --tmpfs "/scratch:rw,nosuid,nodev,noexec,size=$scratch,uid=$(id -u),gid=$(id -g)" \
      --mount "type=bind,source=$stage/source-program.mjs,target=/bootstrap.mjs,readonly" "${mounts[@]}" \
      --entrypoint=/usr/bin/env "$image" -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/scratch TMPDIR=/scratch \
      timeout "$((seconds-10))" node /bootstrap.mjs "${arguments[@]}" 2>/dev/null | head -c 1025
  ) || status=$?
  if ! mvb_worker_finish_directory "$task";then mvb_worker_retain_lock=1;return 1;fi
  if [[ "$status" == 0 ]];then
    local pattern='^[{]"files":([1-9][0-9]{0,2}),"sha256":"([a-f0-9]{64})"[}]$'
    [[ "$result" =~ $pattern ]] && (( BASH_REMATCH[1] >= 1 && BASH_REMATCH[1] <= 256 )) || status=1
  fi
  mvb_worker_journal_close || return 1
  return "$status"
}
