import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, copyFileSync, rmSync, symlinkSync, linkSync, chmodSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { environment, composeFixture } from './backup-test-fixtures.mjs';
import { publicInstallationSourceWorkers } from './public-install-source.mjs';

const template = readFileSync(new URL('../install-private.sh', import.meta.url), 'utf8');
const lockStart = template.indexOf('trusted_install_parent() {');
const lockEnd = template.indexOf("\ntrap 'installer_exit_status=", lockStart);
assert.ok(lockStart > 0 && lockEnd > lockStart);
const lockFunctions = template.slice(lockStart, lockEnd).replace('@SOURCE_BOOTSTRAP_WORKERS@', () => publicInstallationSourceWorkers());
const source = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
const selectStart = template.indexOf('\nbackup_install_enabled=0');
const selectEnd = template.indexOf('\nneeds_source=0', selectStart);
const setupStart = template.indexOf('\nif (( backup_install_enabled )); then\n  [[ -f "$root/scripts/backup-install.sh"');
const setupEnd = template.indexOf('\nif [[ ! -e "$root/.env" ]]', setupStart);
const prepareStart = template.indexOf('\nif (( backup_install_enabled )); then\n  mvb_compose+=(-f "$mvn_overlay")');
const prepareEnd = template.indexOf('\ndatabase_id=$(resolve_database_container)', prepareStart);
const finalStart = template.indexOf('\ncompose=(compose -f compose.yaml');
const finalEnd = template.indexOf('\nrealm_file=', finalStart);
for (const [start, end] of [[selectStart,selectEnd],[setupStart,setupEnd],[prepareStart,prepareEnd],[finalStart,finalEnd]]) assert.ok(start > 0 && end > start);
function workspace(check) {
  const root = mkdtempSync(join(tmpdir(), 'milvago-production-backup-adapter-'));
  const run = (script, variables = {}) => spawnSync('/bin/bash', ['-euo', 'pipefail', '-c',
    'umask 077\nfail(){ printf \'%s\\n\' "$1" >&2; exit 1; }\nroot=$QA_ROOT\n' + script], {
    env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, QA_ROOT: root, QA_SOURCE: source, ...variables },
    timeout: 5000, encoding: 'utf8', maxBuffer: 16384,
  });
  try { check({ root, run }); } finally { rmSync(root, { recursive: true, force: true }); }
}

test('production selection persists across reruns and never treats damaged state as disabled backups', () => workspace(({ root, run }) => {
  const selection = template.slice(selectStart, selectEnd) + '\nprintf "%s" "$backup_install_enabled"';
  assert.equal(run(selection).stdout, '0');
  assert.equal(run(selection, { MILVAGO_BACKUP_CLIENT_FILE: join(root, 'private.json') }).stdout, '1');
  assert.equal(run(selection, { MILVAGO_BACKUP_GENERATION: 'c'.repeat(32) }).stdout, '1');
  const empty = run(selection, { MILVAGO_BACKUP_CLIENT_FILE: '' });
  assert.equal(empty.status, 1);
  assert.equal(empty.stdout, '');
  mkdirSync(join(root, '.local'));
  const marker = join(root, '.local/production-backup');
  for (const create of [() => mkdirSync(marker), () => writeFileSync(marker, 'corrupt'), () => symlinkSync(join(root, 'absent'), marker)]) {
    create();
    const result = run(selection);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, '1');
    rmSync(marker, { recursive: true });
  }
}));

test('release setup isolates public state from realm secrets and uses only the authenticated image and native identity', () => workspace(({ root, run }) => {
  mkdirSync(join(root, 'scripts'));
  copyFileSync(new URL('backup-install.sh', import.meta.url), join(root, 'scripts/backup-install.sh'));
  copyFileSync(new URL('backup-install-workers.sh', import.meta.url), join(root, 'scripts/backup-install-workers.sh'));
  for (const name of ['backup-install.sh', 'backup-install-workers.sh']) chmodSync(join(root, 'scripts', name), 0o644);
  const setup = lockFunctions + `
installer_lock=''
acquire_installer_lock "$root"
backup_install_enabled=1
backup_install_state="$root/.local/production-backup"
BACKUP_IMAGE=$QA_IMAGE
BACKUP_NATIVE_DIGEST=$QA_NATIVE
NODE_IMAGE=$QA_NODE_IMAGE
DOCKER_CONFIG=/fixture/private-registry-auth
docker_as_root=1
` + template.slice(setupStart, setupEnd) + `
[[ "$mvb_state" == "$root/.local/production-backup" && "$mvb_source" == "$root" ]]
[[ "$MILVAGO_BACKUP_IMAGE" == "$QA_IMAGE" && "$MILVAGO_BACKUP_RUNTIME_ID" == "$QA_NATIVE" ]]
[[ "$mvb_authenticated_image" == "$QA_IMAGE" && "$backup_install_started" == 1 ]]
[[ "$mvb_receipts_parent" == "$installer_lock" && -f "$installer_lock/owner" ]]
declare -F mvb_worker_journal_open >/dev/null
[[ "$(stat -c '%a' "$mvb_state")" == 700 && -z "$mvb_lock" ]]
[[ ! -e "$root/.env" && ! -e "$root/.local/generated/realm.json" ]]
if (( EUID != 0 )); then [[ "\${mvb_engine[*]}" == 'sudo env DOCKER_CONFIG=/fixture/private-registry-auth docker' ]]; else [[ "\${mvb_engine[*]}" == docker ]]; fi
[[ "\${mvb_compose[0]}" == --project-directory && "\${mvb_compose[1]}" == "$root" ]]
release_installer_lock
`;
  const result = run(setup, { QA_IMAGE: environment().image, QA_NATIVE: environment().nativeDigest, QA_NODE_IMAGE: 'sha256:' + 'd'.repeat(64) });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
}));

test('backup setup refuses missing, linked or writable worker code before sourcing or creating state', () => {
  for (const fault of ['missing', 'symlink', 'hardlink', 'writable']) workspace(({ root, run }) => {
    mkdirSync(join(root, 'scripts'));
    copyFileSync(new URL('backup-install.sh', import.meta.url), join(root, 'scripts/backup-install.sh'));
    chmodSync(join(root, 'scripts/backup-install.sh'), 0o644);
    const worker = join(root, 'scripts/backup-install-workers.sh');
    const sentinel = join(root, 'sentinel');
    writeFileSync(sentinel, 'printf unsafe-source-executed\\n', { mode: 0o600 });
    if (fault === 'symlink') symlinkSync(sentinel, worker);
    if (fault === 'hardlink') linkSync(sentinel, worker);
    if (fault === 'writable') {
      copyFileSync(sentinel, worker);
      chmodSync(worker, 0o666);
    }
    const result = run(lockFunctions + `
installer_lock=''
acquire_installer_lock "$root"
trap 'release_installer_lock' EXIT
backup_install_enabled=1
backup_install_state="$root/.local/production-backup"
` + template.slice(setupStart, setupEnd));
    assert.equal(result.status, 1, fault + ': ' + result.stderr);
    assert.equal(result.stdout, '', fault);
    assert.match(result.stderr, /helpers are unsafe or unavailable/);
    assert.equal(readFileSync(sentinel, 'utf8'), 'printf unsafe-source-executed\\n');
    assert.equal(existsSync(join(root, '.local')), false);
  });
});

test('backup setup requires the acquiring root process and cannot fall back to the legacy transport', () => {
  for (const fault of ['missing-lock', 'different-process', 'subshell']) workspace(({ root, run }) => {
    mkdirSync(join(root, 'scripts'));
    for (const name of ['backup-install.sh', 'backup-install-workers.sh']) {
      copyFileSync(new URL(name, import.meta.url), join(root, 'scripts', name));
      chmodSync(join(root, 'scripts', name), 0o644);
    }
    const block = template.slice(setupStart, setupEnd);
    const result = run(lockFunctions + `
installer_lock=''
installer_lock_pid=''
backup_install_enabled=1
backup_install_state="$root/.local/production-backup"
` + (fault === 'missing-lock' ? '' : `
acquire_installer_lock "$root"
trap 'installer_lock_pid=$BASHPID; release_installer_lock' EXIT
`) + (fault === 'different-process' ? 'installer_lock_pid=1\n' : '')
      + (fault === 'subshell' ? '(\n' + block + '\n)' : block));
    assert.equal(result.status, 1, fault + ': ' + result.stderr);
    assert.equal(result.stdout, '', fault);
    assert.match(result.stderr, /requires the primary installation lock/);
    assert.equal(existsSync(join(root, '.local')), false);
  });
});

test('failed preparation stops before the origin reader can create or start PostgreSQL', () => workspace(({ run }) => {
  const block = 'mvn_overlay="$root/native.yaml"\nmvb_compose=()\n' + template.slice(prepareStart, prepareEnd);
  const failed = run('backup_install_enabled=1\nmvb_prepare(){ return 1; }\n' + block + '\nprintf database-action');
  assert.equal(failed.status, 1);
  assert.ok(!failed.stdout.includes('database-action'));
  for (const enabled of [0,1]) {
    const result = run('backup_install_enabled=' + enabled + '\nmvb_prepare(){ [[ "${mvb_compose[*]}" == "-f $mvn_overlay" ]]; }\n' + block + '\nprintf database-action');
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.endsWith('database-action'));
  }
  assert.ok(setupStart > template.indexOf('[[ "$actual_native_digest" == "$BACKUP_NATIVE_DIGEST" ]]'));
  assert.ok(prepareStart < template.indexOf('up -d --no-build --wait --wait-timeout 180 database identity-database'));
}));

test('the final private-image model is validated with the archive overlay last without leaking another services environment', () => workspace(({ root, run }) => {
  const { model } = composeFixture();
  model.services.application = { environment: { SYNTHETIC_PRIVATE: 'synthetic-private-marker' } };
  const path = join(root, 'model.json');
  const prefix = `backup_install_enabled=1
override="$root/.local/generated/compose.private.yaml"
mvn_overlay="$root/.local/production-postgres/native.yaml"
mvn_verify_model(){ [[ " \${mvn_compose[*]} " == *" -f $mvn_overlay "* ]]; }
mvb_exec(){
  [[ "$1" == 25 && "$2" == compose ]]
  expected=(-f "$root/compose.backup.yaml" --profile backup --profile backup-prepare --profile backup-observe config --format json)
  actual=("\${@: -11}")
  for index in "\${!expected[@]}"; do [[ "\${actual[index]}" == "\${expected[index]}" ]]; done
  cat "$QA_MODEL"
}
mvb_node(){ [[ "$*" == 'input validate-model' ]]; node -- "$QA_SOURCE/scripts/backup-install-input.mjs" validate-model; }
`;
  const options = { QA_MODEL: path, MILVAGO_BACKUP_IMAGE: environment().image,
    MILVAGO_BACKUP_RUNTIME_ID: environment().nativeDigest, MILVAGO_BACKUP_GENERATION: environment().generation };
  writeFileSync(path, JSON.stringify(model));
  const good = run(prefix + template.slice(finalStart, finalEnd), options);
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.stdout + good.stderr, '');
  model.services.database.command = ['postgres'];
  writeFileSync(path, JSON.stringify(model));
  const bad = run(prefix + template.slice(finalStart, finalEnd), options);
  assert.equal(bad.status, 1);
  assert.equal(bad.stdout, '');
  assert.ok(!bad.stderr.includes('synthetic-private-marker'));
}));

test('final database recreation drains the scheduler and restarts it only after PostgreSQL becomes ready', () => {
  const start = template.indexOf("fail 'The old API, identity and storage consumers could not be drained.'");
  const drain = template.indexOf('stop --timeout 120 backup-scheduler', start);
  const recreate = template.indexOf('up -d --no-build --wait --wait-timeout 180 database identity-database', drain);
  const ready = template.indexOf("(( database_ready )) || fail", recreate);
  const resume = template.indexOf('up -d --no-deps --no-build backup-scheduler', ready);
  const migrate = template.indexOf('--exit-code-from migrate migrate', resume);
  assert.ok(start > 0 && start < drain && drain < recreate && recreate < ready && ready < resume && resume < migrate);
});
