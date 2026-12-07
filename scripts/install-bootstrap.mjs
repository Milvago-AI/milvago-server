import { readFileSync } from 'node:fs';
import { serializeInstallationSourceManifest } from './install-source.mjs';

export const installationBootstrapNodeImage = 'node:26.13.0-trixie-slim@sha256:e4db4c914bf8ad241bd24804fc25d272d89bad97e68cdc8a1414862790a02c39';
const emptyHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

function policy(value) {
  const fields = ['product', 'sourceCommit', 'publicKeyPath', 'publicKeySha256', 'requiredFiles', 'entrypoint'];
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).sort().join('\0') !== fields.sort().join('\0') || !Array.isArray(value.requiredFiles)
    || value.requiredFiles.length === 0 || new Set(value.requiredFiles).size !== value.requiredFiles.length
    || typeof value.publicKeyPath !== 'string' || !value.publicKeyPath.endsWith('.pub')
    || typeof value.entrypoint !== 'string' || !value.entrypoint.endsWith('.sh')
    || typeof value.publicKeySha256 !== 'string' || !/^[a-f0-9]{64}$/.test(value.publicKeySha256) || /^0+$/.test(value.publicKeySha256)) {
    throw new Error('Invalid installation bootstrap policy.');
  }
  const paths = [...new Set([...value.requiredFiles, value.publicKeyPath, value.entrypoint])].sort();
  serializeInstallationSourceManifest({ schema: 1, kind: 'milvago.installation-source', product: value.product, sourceCommit: value.sourceCommit,
    files: paths.map(path => ({ path, bytes: 0, sha256: emptyHash })) });
  return { product: value.product, sourceCommit: value.sourceCommit, publicKeyPath: value.publicKeyPath,
    publicKeySha256: value.publicKeySha256, requiredFiles: paths };
}

export function installationSourceWorkerProgram(options) {
  const admitted = policy(options);
  const verifier = readFileSync(new URL('./install-source.mjs', import.meta.url), 'utf8');
  return verifier + '\nconst bootstrapPolicy = ' + JSON.stringify(admitted) + ';\n'
    + 'try { const receipt = materializeInstallationSource({ ...bootstrapPolicy, directory: process.env.MILVAGO_SOURCE_INCOMING, destination: process.env.MILVAGO_SOURCE_SNAPSHOT });\n'
    + 'process.stdout.write(JSON.stringify(receipt)); } catch { process.stderr.write("Source bootstrap unavailable.\\n"); process.exitCode = 1; }\n';
}

// The generated file is an independently distributed trust root. It carries
// verifier code and policy; nothing executable is imported from the input tree.
export function renderInstallationSourceBootstrap(options) {
  const admitted = policy(options);
  const program = installationSourceWorkerProgram(options);
  const delimiter = 'MILVAGO_AUTHENTICATED_SOURCE_NODE';
  if (program.split('\n').includes(delimiter)) throw new Error('Invalid embedded bootstrap program.');
  const coordinator = readFileSync(new URL('./backup-install.sh', import.meta.url), 'utf8');
  const journal = readFileSync(new URL('./backup-install-workers.sh', import.meta.url), 'utf8');
  const header = String.raw`#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin
unset BASH_ENV ENV NODE_OPTIONS NODE_PATH
bootstrap_fail(){ printf 'Source bootstrap unavailable.\n' >&2;exit 1; }
[[ "$(uname -s)" == Linux && "$EUID" != 0 && $# -ge 2 ]] || bootstrap_fail
bootstrap_incoming=$1
bootstrap_snapshot=$2
shift 2
if (( $# ));then [[ "$1" == -- ]] || bootstrap_fail;shift;fi
for bootstrap_argument in "$@";do
  case "$bootstrap_argument" in --authenticated-source-directory|--authenticated-source-directory=*|--authenticated-manifest|--authenticated-manifest=*|--source-commit|--source-commit=*|--installation-product|--installation-product=*) bootstrap_fail;;esac
done
for bootstrap_tool in docker id stat readlink timeout sync mktemp rmdir uname head find;do command -v "$bootstrap_tool" >/dev/null || bootstrap_fail;done
bootstrap_tmp=/tmp
if [[ -v TMPDIR ]];then bootstrap_tmp=$TMPDIR;fi
[[ -n "$bootstrap_tmp" && "$bootstrap_tmp" == /* && "$(readlink -f -- "$bootstrap_tmp")" == "$bootstrap_tmp" ]] || bootstrap_fail
bootstrap_control=''
mvb_journal_directory=''
mvb_state=''
mvb_engine=(docker)
`;
  const cleanup = String.raw`
bootstrap_cleanup(){
  local failed=0
  [[ -n "$bootstrap_control" ]] || return 0
  mvb_worker_journal_cleanup && mvb_worker_journal_close || failed=1
  if (( failed == 0 ));then
    mvb_worker_directory "$bootstrap_control" || return 1
    [[ "$(stat -c '%d:%i' -- "$bootstrap_control")" == "$bootstrap_control_identity" ]] || return 1
    rmdir -- "$bootstrap_control" || return 1
    bootstrap_control=''
  fi
  return "$failed"
}
trap 'bootstrap_exit=$?; bootstrap_cleanup || bootstrap_exit=1;exit "$bootstrap_exit"' EXIT
trap 'exit 1' HUP INT TERM
for bootstrap_path in "$bootstrap_incoming" "$bootstrap_snapshot";do
  [[ "$bootstrap_path" == /* && "$bootstrap_path" != / && "$bootstrap_path" != *','* \
    && "$bootstrap_path" != *$'\n'* && "$bootstrap_path" != *$'\r'* && -d "$bootstrap_path" && ! -L "$bootstrap_path" \
    && "$(readlink -f -- "$bootstrap_path")" == "$bootstrap_path" ]] || bootstrap_fail
  mvb_trusted_parents "$bootstrap_path" || bootstrap_fail
  bootstrap_mode=$(stat -c '%a' -- "$bootstrap_path") || bootstrap_fail
  (( (8#$bootstrap_mode & 0022) == 0 )) || bootstrap_fail
done
[[ "$(stat -c '%u:%a' -- "$bootstrap_snapshot")" == "$EUID:700" ]] || bootstrap_fail
[[ "$bootstrap_incoming" != "$bootstrap_snapshot" && "$bootstrap_incoming" != "$bootstrap_snapshot/"* \
  && "$bootstrap_snapshot" != "$bootstrap_incoming/"* ]] || bootstrap_fail
bootstrap_nonempty=$(find -P "$bootstrap_snapshot" -mindepth 1 -maxdepth 1 -printf x -quit 2>/dev/null) || bootstrap_fail
[[ -z "$bootstrap_nonempty" ]] || bootstrap_fail
bootstrap_snapshot_identity=$(stat -c '%d:%i' -- "$bootstrap_snapshot") || bootstrap_fail
bootstrap_control=$(mktemp -d "$bootstrap_tmp/milvago-source-bootstrap.XXXXXXXXXXXX") || bootstrap_fail
bootstrap_control_identity=$(stat -c '%d:%i' -- "$bootstrap_control") || bootstrap_fail
mvb_worker_journal_open "$bootstrap_control" || bootstrap_fail
`;
  const launch = String.raw`
[[ "$bootstrap_image" =~ ^sha256:[a-f0-9]{64}$ && ! "$bootstrap_image" =~ ^sha256:0+$ ]] || bootstrap_fail
bootstrap_user=$(id -u):$(id -g)
mvb_worker_begin source-package-snapshot "$bootstrap_image" none "$bootstrap_user" || bootstrap_fail
bootstrap_task=$mvb_task_directory
bootstrap_status=0
bootstrap_receipt=$(
umask 022
mvb_exec 55 run --rm -i --cidfile "$mvb_task_cid_file" --name "$mvb_task_name" --pull=never --log-driver=none \
  --read-only --network=none --user "$bootstrap_user" --cap-drop=ALL --security-opt=no-new-privileges \
  --memory=128m --memory-swap=128m --cpus=0.5 --pids-limit=32 --ulimit core=0:0 --ulimit fsize=4194304:4194304 \
  --label "ai.milvago.install.owner=$mvb_task_nonce" \
  --tmpfs "/scratch:rw,nosuid,nodev,noexec,size=16m,uid=$(id -u),gid=$(id -g)" \
  --mount "type=bind,source=$bootstrap_incoming,target=/incoming,readonly" \
  --mount "type=bind,source=$bootstrap_snapshot,target=/snapshot" \
  --entrypoint=/usr/bin/env "$bootstrap_image" -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/scratch TMPDIR=/scratch \
  MILVAGO_SOURCE_INCOMING=/incoming MILVAGO_SOURCE_SNAPSHOT=/snapshot timeout 40 node --input-type=module \
`;
  const receipt = [
    ') || bootstrap_status=$?',
    'mvb_worker_finish_directory "$bootstrap_task" || bootstrap_fail',
    '(( bootstrap_status == 0 )) || bootstrap_fail',
    '(( ${#bootstrap_receipt} <= 2048 )) || bootstrap_fail',
    "bootstrap_pattern='^[{]\"product\":\"" + admitted.product + "\",\"sourceCommit\":\"" + admitted.sourceCommit
      + "\",\"manifestSha256\":\"([a-f0-9]{64})\",\"publicKeySha256\":\"" + admitted.publicKeySha256
      + "\",\"files\":([0-9]{1,3}),\"bytes\":([0-9]{1,8})[}]$'",
    '[[ "$bootstrap_receipt" =~ $bootstrap_pattern ]] || bootstrap_fail',
    'bootstrap_manifest=${BASH_REMATCH[1]}',
    '(( BASH_REMATCH[2] >= 1 && BASH_REMATCH[2] <= 256 && BASH_REMATCH[3] <= 16777216 )) || bootstrap_fail',
    '[[ -d "$bootstrap_snapshot" && ! -L "$bootstrap_snapshot" && "$(readlink -f -- "$bootstrap_snapshot")" == "$bootstrap_snapshot"',
    '  && "$(stat -c \'%d:%i\' -- "$bootstrap_snapshot")" == "$bootstrap_snapshot_identity"',
    '  && "$(stat -c \'%u:%a\' -- "$bootstrap_snapshot")" == "$EUID:500" ]] || bootstrap_fail',
    '[[ -f "$bootstrap_snapshot/' + options.entrypoint + '" && ! -L "$bootstrap_snapshot/' + options.entrypoint + '"',
    '  && "$(stat -c \'%u:%a:%h\' -- "$bootstrap_snapshot/' + options.entrypoint + '")" == "$EUID:444:1" ]] || bootstrap_fail',
    'bootstrap_cleanup || bootstrap_fail',
    'env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/nonexistent TMPDIR=/tmp bash "$bootstrap_snapshot/' + options.entrypoint
      + '" --authenticated-source-directory "$bootstrap_snapshot" --authenticated-manifest "$bootstrap_manifest" --source-commit "' + admitted.sourceCommit
      + '" --installation-product "' + admitted.product + '" "$@"',
    '',
  ].join('\n');
  return header + '\n' + coordinator + '\n' + journal + '\n' + cleanup
    + '\nbootstrap_image=$(mvb_exec 15 image inspect --format \'{{.Id}}\' \'' + installationBootstrapNodeImage + '\' 2>/dev/null) || bootstrap_fail\n'
    + launch + "<<'" + delimiter + "' 2>/dev/null | head -c 2049\n" + program + '\n' + delimiter + '\n' + receipt;
}
