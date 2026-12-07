import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const installer = await readFile(new URL('../install-private.sh', import.meta.url), 'utf8');
const authentication = installer.indexOf('[[ "$actual_native_digest" == "$BACKUP_NATIVE_DIGEST" ]]');
const prepareBegin = installer.indexOf('mvn_compose=(--project-directory', authentication);
const prepareEnd = installer.indexOf('database_id=$(resolve_database_container)', prepareBegin);
const modelBegin = installer.indexOf('compose=(compose -f compose.yaml', prepareEnd);
const modelEnd = installer.indexOf('realm_file=', modelBegin);
const admitBegin = installer.indexOf('mvn_admit_database milvago ', modelEnd);
const admitEnd = installer.indexOf('identity_id=', admitBegin);
assert.ok(authentication > 0 && prepareBegin > authentication && prepareEnd > prepareBegin
  && modelBegin > prepareEnd && modelEnd > modelBegin && admitBegin > modelEnd && admitEnd > admitBegin);
const setup = [
  'set -euo pipefail', 'root="$QA_ROOT/install";override="$QA_ROOT/private.yaml"',
  'fail(){ exit 71; }', 'event(){ printf "%s\\n" "$1" >> "$QA_ROOT/events"; }',
  'backup_install_enabled=$QA_BACKUP;mvb_compose=(-f backup.yaml)',
  'mvn_reference=registry.invalid/backup@sha256:$(printf "9%.0s" {1..64})',
  'trusted_install_directory(){ [[ -d "$1" && ! -L "$1" ]]; }',
  'mvn_read_project(){ event project;mvn_project=fixture; }',
  'mvn_prepare(){ event prepare;[[ "$QA_FAULT" != prepare ]] || return 1;mvb_native_support_ready=1; }',
  'mvn_write_overlay(){ event overlay;[[ "$mvb_native_support_ready" == 1 && "$QA_FAULT" != overlay ]] || return 1;mvn_overlay="$1/module.json"; }',
  'mvb_prepare(){ event backup;[[ "${mvb_compose[-1]}" == "$mvn_overlay" ]]; }',
  'mvb_exec(){ shift;printf "{}"; }',
  'mvb_node(){ cat >/dev/null;event backup-model; }',
  'mvn_verify_model(){ event model;[[ "${mvn_compose[*]}" == *"$mvn_overlay"* && "$QA_FAULT" != model ]]; }',
  'mvn_admit_database(){',
  '  event administrator;[[ "$*" == "milvago milvago_migration milvago_runtime milvago_projector" ]]',
  '  [[ "$QA_FAULT" != administrator ]] || return 1',
  '  if [[ "$QA_FAULT" != missing-proof ]];then mvn_admitted=1;fi',
  '}',
].join('\n');
async function scenario(t, fault = '', backup = false) {
  const root = await mkdtemp(join(tmpdir(), 'native-community-entry-')); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'install/.local'), { recursive: true, mode: 0o700 });
  const program = [setup, installer.slice(prepareBegin, prepareEnd), installer.slice(modelBegin, modelEnd),
    installer.slice(admitBegin, admitEnd), 'event complete'].join('\n');
  const result = spawnSync('/usr/bin/bash', ['-c', program], { encoding: 'utf8', timeout: 5000, maxBuffer: 4096,
    env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, QA_ROOT: root, QA_FAULT: fault, QA_BACKUP: backup ? '1' : '0' } });
  const events = (await readFile(join(root, 'events'), 'utf8')).trim().split('\n');
  return { result, events };
}
for (const backup of [false, true]) test(`the actual Community native entry blocks run before migration with backups ${backup}`, async t => {
  const { result, events } = await scenario(t, '', backup);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(events, ['project','prepare','overlay', ...(backup ? ['backup','backup-model'] : []), 'model','administrator','complete']);
  assert.equal(result.stdout.includes('fixture-secret'), false);
});
for (const fault of ['prepare','overlay','model','administrator','missing-proof']) test(`Community native ${fault} cannot reach completion`, async t => {
  const { result, events } = await scenario(t, fault);
  assert.equal(result.status, 71); assert.ok(!events.includes('complete'));
  if (['prepare','overlay','model'].includes(fault)) assert.ok(!events.includes('administrator'));
});
