import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { publicInstallationSourceWorkers } from './public-install-source.mjs';

const installer = readFileSync(new URL('../install-private.sh', import.meta.url), 'utf8');
const begin = installer.indexOf('trusted_install_parent() {');
const end = installer.indexOf("\ntrap 'installer_exit_status=", begin);
assert.ok(begin > 0 && end > begin);
const functions = installer.slice(begin, end).replace('@SOURCE_BOOTSTRAP_WORKERS@', () => publicInstallationSourceWorkers());
function check(body) {
  const root = mkdtempSync(join(tmpdir(), 'milvago-install-lock-'));
  try {
    const script = 'set -euo pipefail\numask 077\ninstaller_lock=\'\'\ninstaller_lock_identity=\'\'\nstage=\'\'\nauth_dir=\'\'\nbackup_install_started=0\n'
      + functions + '\n' + body;
    const path = join(root, 'check.sh');
    writeFileSync(path, script, { mode: 0o600 });
    const result = spawnSync('/bin/bash', [path, root], {
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root },
      timeout: 5000, encoding: 'utf8', maxBuffer: 8192,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout + result.stderr, '');
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('global installation lock is acquired before source refresh and configuration writers', () => {
  const call = installer.indexOf('\nacquire_installer_lock "$root"');
  assert.ok(call > end && call < installer.indexOf('\nneeds_source=0'));
  assert.ok(call < installer.indexOf('printf \'Generating local configuration'));
  assert.ok(installer.includes("trap 'exit 1' HUP INT TERM"));
});

test('the lock serializes a fresh directory without creating the installation or changing its data', () => check(`
target="$1/new/installation"
acquire_installer_lock "$target"
[[ ! -e "$target" && -d "$installer_lock" && -f "$installer_lock/owner" ]]
[[ "$(stat -c '%u:%a' "$installer_lock")" == "$EUID:700" ]]
[[ "$(stat -c '%u:%a:%h' "$installer_lock/owner")" == "$EUID:600:1" ]]
saved=$installer_lock
release_installer_lock
[[ ! -e "$saved" && ! -e "$target" ]]
`));

test('a concurrent process cannot acquire or remove the first installers lock', () => check(`
target="$1/installation"
acquire_installer_lock "$target"
original=$(cat "$installer_lock/owner")
{
  printf 'set -euo pipefail\\numask 077\\ninstaller_lock=\\x27\\x27\\ninstaller_lock_identity=\\x27\\x27\\n'
  declare -f trusted_install_parent acquire_installer_lock release_installer_lock
  printf '\\nif acquire_installer_lock "$1"; then exit 99; fi\\n'
} > "$1/second.sh"
bash "$1/second.sh" "$target"
[[ "$(cat "$installer_lock/owner")" == "$original" ]]
release_installer_lock
`));

test('an inherited Bash subshell cannot release the parent lock even though dollar-dollar is unchanged',()=>check(`
acquire_installer_lock "$1/installation"
original=$(cat "$installer_lock/owner")
if (release_installer_lock);then exit 1;fi
[[ "$(cat "$installer_lock/owner")" == "$original" ]]
release_installer_lock
`));

test('unexpected worker entries preserve the outer owner marker until explicit quiescence',()=>check(`
acquire_installer_lock "$1/installation"
original=$(cat "$installer_lock/owner")
mkdir -m 700 "$installer_lock/backup-workers"
if release_installer_lock;then exit 1;fi
[[ "$(cat "$installer_lock/owner")" == "$original" ]]
rmdir "$installer_lock/backup-workers"
ln -s "$1/missing" "$installer_lock/unknown"
if release_installer_lock;then exit 1;fi
[[ "$(cat "$installer_lock/owner")" == "$original" ]]
rm "$installer_lock/unknown"
release_installer_lock
`));

test('symlinks, parent traversal and non-sticky writable parents refuse before creating a lock', () => check(`
mkdir "$1/actual"
ln -s "$1/actual" "$1/symbolic"
for target in "$1/symbolic/install" "$1/actual/../install" "$1/actual/." /; do
  if acquire_installer_lock "$target"; then exit 1; fi
done
chmod 0777 "$1/actual"
if acquire_installer_lock "$1/actual/install"; then exit 1; fi
[[ -z "$installer_lock" ]]
chmod 1777 "$1/actual"
acquire_installer_lock "$1/actual/install"
release_installer_lock
`));

test('a stale lock and a substituted directory are preserved for operator investigation', () => check(`
target="$1/installation"
mkdir -m 0700 "$1/.installation.milvago-install.lock"
if acquire_installer_lock "$target"; then exit 1; fi
[[ -z "$installer_lock" ]]
rmdir "$1/.installation.milvago-install.lock"
acquire_installer_lock "$target"
mv "$installer_lock" "$1/saved"
mkdir -m 0700 "$installer_lock"
printf '%s\\n' "$$" > "$installer_lock/owner"
if release_installer_lock; then exit 1; fi
[[ -f "$installer_lock/owner" && -f "$1/saved/owner" ]]
rm "$installer_lock/owner"
rmdir "$installer_lock"
mv "$1/saved" "$installer_lock"
release_installer_lock
`));

test('lock owner symlinks, hardlinks and changed contents refuse without deleting unrelated files', () => check(`
acquire_installer_lock "$1/installation"
owner="$installer_lock/owner"
mv "$owner" "$1/original-owner"
ln -s "$1/original-owner" "$owner"
if release_installer_lock; then exit 1; fi
rm "$owner"
ln "$1/original-owner" "$owner"
if release_installer_lock; then exit 1; fi
rm "$owner"
printf 'other owner\\n' > "$owner"
if release_installer_lock; then exit 1; fi
[[ -f "$1/original-owner" ]]
rm "$owner"
mv "$1/original-owner" "$owner"
release_installer_lock
`));

test('uncertain native worker containment retains the outer lock while removing temporary registry credentials', () => check(`
acquire_installer_lock "$1/installation"
saved=$installer_lock
auth_dir="$1/private-auth"
mkdir -m 0700 "$auth_dir"
printf 'synthetic-only' > "$auth_dir/config.json"
backup_install_started=1
mvb_cleanup() { return 1; }
if cleanup; then exit 1; fi
[[ -d "$saved" && ! -e "$auth_dir" ]]
backup_install_started=0
cleanup
[[ ! -e "$saved" ]]
`));

test('installer code and operator Compose files must be regular, singly linked and protected from other users writes', () => check(`
path="$1/helper.sh"
printf 'public source\\n' > "$path"
trusted_installer_file "$path"
for mode in 0666 0664 0646; do
  chmod "$mode" "$path"
  if trusted_installer_file "$path"; then exit 1; fi
done
chmod 0600 "$path"
ln "$path" "$1/hard"
if trusted_installer_file "$path"; then exit 1; fi
rm "$1/hard"
ln -s "$path" "$1/symbolic"
if trusted_installer_file "$1/symbolic"; then exit 1; fi
mkdir "$1/public"
printf 'public source\\n' > "$1/public/source"
chmod 0777 "$1/public"
if trusted_installer_file "$1/public/source"; then exit 1; fi
chmod 0700 "$1/public"
trusted_installer_file "$1/public/source"
`));

test('the mounted identity theme rejects writable or linked content, special files and an excessive total size', () => check(`
tree="$1/theme"
mkdir -p "$tree/login"
printf 'public fixture\\n' > "$tree/login/theme.properties"
printf 'hidden fixture\\n' > "$tree/.properties"
trusted_install_tree "$tree"
for mode in 0777 1777; do
  chmod "$mode" "$tree/login"
  if trusted_install_tree "$tree"; then exit 1; fi
done
chmod 0700 "$tree/login"
printf 'sentinel' > "$1/sentinel"
ln -s "$1/sentinel" "$tree/link"
if trusted_install_tree "$tree"; then exit 1; fi
rm "$tree/link"
ln "$1/sentinel" "$tree/hard"
if trusted_install_tree "$tree"; then exit 1; fi
rm "$tree/hard"
mkfifo "$tree/fifo"
if trusted_install_tree "$tree"; then exit 1; fi
rm "$tree/fifo"
for index in 1 2 3 4 5; do truncate -s 4194304 "$tree/asset-$index"; done
if trusted_install_tree "$tree"; then exit 1; fi
[[ "$(cat "$1/sentinel")" == sentinel ]]
`));
