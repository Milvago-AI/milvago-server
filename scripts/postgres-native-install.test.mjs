import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, copyFile, link, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { postgresNativeFixture } from './postgres-native-test-fixtures.mjs';
import { postgresNativeComposeOverlay } from './postgres-native-job.mjs';

const source = fileURLToPath(new URL('../', import.meta.url)), digest = 'a'.repeat(64);
const program = String.raw`set -euo pipefail
source "$QA_SOURCE/scripts/backup-install.sh"
source "$QA_SOURCE/scripts/backup-install-workers.sh"
source "$QA_SOURCE/scripts/postgres-native-install.sh"
event(){ printf '%s\n' "$1" >> "$QA_ROOT/events"; }
timeout(){
  local arg
  for arg in "$@";do if [[ "$arg" == */cid ]];then event "cid-sync:$(basename "$(dirname "$arg")")";fi;done
  command timeout "$@"
}
mvn_source=$QA_SOURCE;mvn_receipts_parent="$QA_ROOT/lock";mvn_project=fixture
mvn_image=sha256:$(printf 'e%.0s' {1..64});mvn_node_image=sha256:$(printf '1%.0s' {1..64})
mvn_reference=registry.invalid/backup@sha256:$(printf '9%.0s' {1..64})
mvb_engine=(/usr/bin/bash "$QA_ROOT/engine.sh")
mvb_lock='';mvb_state='';mvb_worker_retain_lock=0;mvb_journal_directory=''
mvn_owned=0;mvn_owns_journal=0;mvn_attach_pid=''
native_cid=$(printf 'f%.0s' {1..64});node_cid=$(printf 'd%.0s' {1..64});database_cid=$(printf 'c%.0s' {1..64})
mvb_exec(){
  shift
  local last arg previous='' path='' nonce='' operation='' status=0
  local -a variables=()
  for last in "$@";do :;done
  case "$1" in
    image)
      if [[ "$last" == postgres:* ]];then printf 'sha256:%s\n' "$(printf '7%.0s' {1..64})"
      elif [[ "$last" == "$mvn_node_image" ]];then printf '%s\n' "$mvn_node_image"
      else printf '%s\n' "$mvn_image";fi ;;
    volume)
      if [[ "$2" == create ]];then
        [[ -f "$mvb_task_directory/intent" ]] || return 1
        grep -qx "phase=native-install-postgres-support" "$mvb_task_directory/intent" || return 1
        event volume-after-intent;printf '%s\n' "$last"
      else /usr/local/bin/node "$QA_ROOT/fixture.mjs" volume "$mvn_operation" "$mvn_nonce" "$(cat "$QA_ROOT/job-state")" "$QA_FAULT";fi ;;
    create)
      for arg in "$@";do [[ "$previous" != --cidfile ]] || path=$arg;previous=$arg;done
      [[ -n "$path" && -f "@@DOLLAR@@{path%/cid}/intent" ]] || return 1
      event create-after-intent
      [[ "$QA_FAULT" != create ]] || return 1
      printf '%s' "$native_cid" > "$path";chmod 600 "$path"
      printf created > "$QA_ROOT/job-state" ;;
    run)
      for arg in "$@";do
        [[ "$previous" != --cidfile ]] || path=$arg
        case "$arg" in MILVAGO_NATIVE_*=*) variables+=("$arg") ;; esac
        previous=$arg
      done
      [[ -n "$path" && -f "@@DOLLAR@@{path%/cid}/intent" ]] || return 1
      [[ "$QA_FAULT" != node-create ]] || return 1
      printf '%s' "$node_cid" > "$path";chmod 600 "$path"
      /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$QA_ROOT" TMPDIR="$QA_ROOT" "@@DOLLAR@@{variables[@]}" \
        /usr/local/bin/node "$QA_SOURCE/scripts/postgres-native-admission.mjs" "$last" || status=$?
      if [[ "$QA_FAULT" == overlay-after-output && "$last" == overlay ]];then return 1;fi
      return "$status" ;;
    ps)
      [[ "$last" != "id=$node_cid" ]] || return 0
      [[ ! -f "$QA_ROOT/job-state" || "$(cat "$QA_ROOT/job-state")" == removed ]] || printf '%s\n' "$native_cid" ;;
    inspect)
      if [[ "$last" == "$database_cid" ]];then /usr/local/bin/node "$QA_ROOT/fixture.mjs" database
      elif [[ "$2" == --format ]];then
        local owner=$mvn_nonce;[[ "$QA_FAULT" != foreign-owner ]] || owner=$(printf '0%.0s' {1..64})
        printf '%s|%s|%s|none|none|999:999|/mvb-%s|false|0\n' "$native_cid" "$mvn_image" "$owner" "$mvn_nonce"
      else /usr/local/bin/node "$QA_ROOT/fixture.mjs" container "$mvn_operation" "$mvn_nonce" "$(cat "$QA_ROOT/job-state")" "$QA_FAULT";fi ;;
    rm) event remove-native;printf removed > "$QA_ROOT/job-state" ;;
    stop) event stop-native;printf exited > "$QA_ROOT/job-state" ;;
    compose)
      if [[ " $* " == *' config '* ]];then /usr/local/bin/node "$QA_ROOT/fixture.mjs" model
      elif [[ " $* " == *' ps '* ]];then printf '%s\n' "$database_cid"
      else return 1;fi ;;
    exec)
      [[ "$2" == -i && "$3" == "$database_cid" && " $* " == *' postgres-native-admission '* ]] || return 1
      local bytes;bytes=$(head -c 16385)
      [[ "$bytes" == *"SELECT 'milvago-native-support-ready';"* ]] || return 1
      event administrator-input-received
      case "$QA_FAULT" in sql-empty) return 0 ;; sql-error) return 1 ;; sql-nul) printf 'milvago-native-support-ready\0\n' ;;
        *) printf 'milvago-native-support-ready\n' ;; esac ;;
    *) return 1 ;;
  esac
}
status=0
if [[ "$QA_ACTION" == project ]];then mvn_compose=(-f fixture.yaml);mvn_read_project || status=$?
else mvn_prepare || status=$?;fi
if [[ "$status" == 0 && "$QA_ACTION" == overlay ]];then mvn_write_overlay "$QA_ROOT/public" || status=$?;fi
if [[ "$status" == 0 && "$QA_ACTION" == admit ]];then
  mvn_compose=(-f fixture.yaml)
  mvn_admit_database milvago milvago_migration milvago_runtime milvago_projector || status=$?
fi
printf '%s\n' "$status" > "$QA_ROOT/status"
printf '%s\n' "@@DOLLAR@@{mvb_native_support_ready:-0}" > "$QA_ROOT/ready"
printf '%s\n' "@@DOLLAR@@{mvn_admitted:-0}" > "$QA_ROOT/admitted"
printf '%s\n' "@@DOLLAR@@{mvb_worker_retain_lock:-0}" > "$QA_ROOT/retain"
printf '%s\n' "$mvn_project" > "$QA_ROOT/project"
`.replaceAll('@@DOLLAR@@', '$');

const engine = String.raw`set -euo pipefail
[[ "$1" == start && "$2" == -ai ]] || exit 41
read -r signature nonce operation extra
[[ "$signature" == MILVAGO-INSTALL-ACK/1 && "$nonce" =~ ^[a-f0-9]{64}$ && -z "$extra" ]] || exit 42
directory="$QA_ROOT/lock/backup-workers/task-$nonce"
[[ -f "$directory/intent" && "$(cat "$directory/cid")" == "$3" ]] || exit 43
grep -qx "phase=native-$operation" "$directory/intent" || exit 44
grep -qx "cid-sync:task-$nonce" "$QA_ROOT/events" || exit 45
printf 'ack:%s\n' "$operation" >> "$QA_ROOT/events"
if read -r -t 0.03 extra;then exit 46;else status=$?;fi
(( status > 128 )) || exit 47
printf exited > "$QA_ROOT/job-state"
if [[ "$operation" == postgres-support-digest ]];then
  if [[ "$QA_FAULT" == output-nul ]];then printf '%s\0\n' "$QA_DIGEST"
  else printf '%s\n' "$QA_DIGEST";fi
fi
[[ "$QA_FAULT" != exit ]] || exit 48
`.replaceAll('@@DOLLAR@@', '$');

async function scenario(t, { fault = 'none', action = 'prepare', stale = false, staging = null } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'native-shell-')); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'lock'), { mode: 0o700 }); await mkdir(join(root, 'public'), { mode: 0o700 });
  const staged = join(root, 'source'); await mkdir(staged, { mode: 0o755 });
  await mkdir(join(staged, 'scripts'), { mode: 0o755 }); await mkdir(join(staged, 'deploy'), { mode: 0o755 });
  for (const name of ['backup-install.sh','backup-install-workers.sh','postgres-native-install.sh',
    'postgres-native-admission.mjs','postgres-native-job.mjs','postgres-native-model.mjs','recorded-docker-job.mjs']) {
    const path = join(staged, 'scripts', name); await copyFile(join(source, 'scripts', name), path); await chmod(path, 0o444);
  }
  await copyFile(join(source, 'deploy/postgres-native-support.sql'), join(staged, 'deploy/postgres-native-support.sql'));
  await chmod(join(staged, 'deploy/postgres-native-support.sql'), 0o444);
  const overlay = join(root, 'public/compose.postgres-native-' + digest + '.json');
  if (stale) await writeFile(overlay, 'foreign-preserved', { mode: 0o600 });
  if (staging !== null) {
    const bytes = Buffer.from(postgresNativeComposeOverlay({ project: 'fixture', bundleDigest: digest }));
    const pending = overlay + '.pending';
    if (typeof staging === 'number') await writeFile(pending, staging < 0 ? bytes : bytes.subarray(0, staging), { mode: 0o600 });
    else {
      await writeFile(overlay, bytes, { mode: 0o600 });
      if (staging === 'linked') await link(overlay, pending);
      else if (staging === 'symlink') await symlink(overlay, pending);
      else if (staging === 'unrelated-alias') {
        await writeFile(join(root, 'unrelated'), bytes, { mode: 0o600 }); await link(join(root, 'unrelated'), pending);
      } else {
        await writeFile(pending, staging === 'foreign-prefix' ? 'image/png' : staging === 'oversized' ? Buffer.alloc(4097) : bytes, { mode: 0o600 });
        if (staging === 'writable') await chmod(pending, 0o666);
      }
    }
  }
  await writeFile(join(root, 'engine.sh'), engine, { mode: 0o600 });
  const fixtureModule = new URL('./postgres-native-test-fixtures.mjs', import.meta.url).href;
  await writeFile(join(root, 'fixture.mjs'), `import {postgresNativeFixture} from ${JSON.stringify(fixtureModule)};
const [part,operation,nonce,status,fault]=process.argv.slice(2);
const {plan,row,volume}=postgresNativeFixture(operation??'install-postgres-support',{nonce:nonce??'b'.repeat(64)});
row.Name='/mvb-'+plan.nonce;row.Config.Labels['ai.milvago.install.owner']=fault==='foreign-owner'?'0'.repeat(64):plan.nonce;
row.State.Status=status??'created';
if(fault==='check'&&operation==='check-postgres-support')row.State.ExitCode=1;
if(fault==='volume-bind')volume.Options={type:'none',device:'/private',o:'bind'};
const name='fixture_postgres_native_'+${JSON.stringify(digest)};
const model={name:'fixture',services:{database:{image:'postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e',environment:{POSTGRES_PASSWORD:'fixture-secret-never-output'},volumes:[{type:'volume',source:'postgres-native-support',target:'/opt/milvago/postgres/extension',read_only:true,volume:{nocopy:true}}]}},volumes:{'postgres-native-support':{external:true,name}}};
const database={Id:'c'.repeat(64),Image:'sha256:'+'7'.repeat(64),Config:{Labels:{'com.docker.compose.project':'fixture','com.docker.compose.service':'database'}},State:{Running:true,Pid:123,Paused:false,Restarting:false},Mounts:[{Type:'volume',Driver:'local',Name:name,Destination:'/opt/milvago/postgres/extension',RW:false}]};
process.stdout.write(JSON.stringify(part==='model'?model:part==='database'?[database]:part==='volume'?[volume]:[row])+'\\n');
`, { mode: 0o600 });
  assert.equal(postgresNativeFixture().plan.bundleDigest, digest);
  const result = spawnSync('/usr/bin/bash', ['-c', program], { encoding: 'utf8', timeout: 25000, maxBuffer: 32768,
    env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, QA_SOURCE: staged, QA_ROOT: root,
      QA_DIGEST: digest, QA_FAULT: fault, QA_ACTION: action } });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!(result.stdout + result.stderr).includes('fixture-secret-never-output'));
  const number = async name => Number((await readFile(join(root, name), 'utf8')).trim());
  let events = '';try { events = await readFile(join(root, 'events'), 'utf8'); } catch {}
  return { root, overlay, status: await number('status'), ready: await number('ready'), admitted: await number('admitted'),
    retain: await number('retain'), project: (await readFile(join(root, 'project'), 'utf8')).trim(), events, lock: await readdir(join(root, 'lock')) };
}

for (const staging of [0, 1, 40, -1, 'linked', 'independent-complete']) test(`public shell resumes staging ${staging} before returning its overlay`, async t => {
  const value = await scenario(t, { action: 'overlay', staging });
  assert.equal(value.status, 0); assert.equal(value.ready, 1);
  assert.equal(await readFile(value.overlay, 'utf8'), postgresNativeComposeOverlay({ project: 'fixture', bundleDigest: digest }));
  assert.equal((await stat(value.overlay)).nlink, 1);
  await assert.rejects(stat(value.overlay + '.pending'), { code: 'ENOENT' });
});

for (const staging of ['foreign-prefix', 'symlink', 'unrelated-alias', 'writable', 'oversized']) test(`public shell preserves valid overlay and refuses ${staging} staging`, async t => {
  const value = await scenario(t, { action: 'overlay', staging });
  assert.notEqual(value.status, 0);
  assert.equal(await readFile(value.overlay, 'utf8'), postgresNativeComposeOverlay({ project: 'fixture', bundleDigest: digest }));
});

test('the real shell and receipts send each ACK only after CID sync, validate, and remove completed jobs', async t => {
  const value = await scenario(t);
  assert.equal(value.status, 0); assert.equal(value.ready, 1); assert.deepEqual(value.lock, []);
  assert.equal((value.events.match(/^ack:/gm) ?? []).length, 3);
  assert.equal((value.events.match(/^remove-native$/gm) ?? []).length, 3);
  assert.ok(value.events.indexOf('create-after-intent') < value.events.indexOf('ack:postgres-support-digest'));
});
test('the shell reads the effective project without emitting its private Compose environment', async t => {
  const value = await scenario(t, { action: 'project' });
  assert.equal(value.status, 0); assert.equal(value.project, 'fixture'); assert.equal(value.ready, 0); assert.deepEqual(value.lock, []);
});
for (const fault of ['create', 'node-create', 'volume-bind', 'output-nul', 'exit', 'check', 'foreign-owner']) {
  test(`native shell ${fault} cannot publish support readiness`, async t => {
    const value = await scenario(t, { fault });
    assert.notEqual(value.status, 0); assert.equal(value.ready, 0);
    if (['create', 'node-create', 'foreign-owner'].includes(fault)) assert.ok(value.lock.includes('backup-workers'));
    else assert.deepEqual(value.lock, []);
    if (['create', 'node-create', 'foreign-owner'].includes(fault)) assert.ok(!value.events.includes('ack:'));
    if (fault === 'foreign-owner') assert.ok(!value.events.includes('remove-native'));
  });
}
test('the shell publishes only its public immutable overlay after successful preparation', async t => {
  const value = await scenario(t, { action: 'overlay' }); assert.equal(value.status, 0);
  const content = await readFile(value.overlay, 'utf8'); assert.equal(JSON.parse(content).volumes['postgres-native-support'].name, 'fixture_postgres_native_' + digest);
  assert.ok(!content.includes('fixture-secret')); assert.deepEqual(value.lock, []);
});
test('overlay output followed by a failing worker status is never published', async t => {
  const value = await scenario(t, { action: 'overlay', fault: 'overlay-after-output' });
  assert.notEqual(value.status, 0); assert.deepEqual(await readdir(join(value.root, 'public')), []);
});
test('an existing foreign overlay is never replaced', async t => {
  const value = await scenario(t, { action: 'overlay', stale: true }); assert.notEqual(value.status, 0);
  assert.equal(await readFile(value.overlay, 'utf8'), 'foreign-preserved');
});
test('administrator input and its exact acknowledgement precede database readiness', async t => {
  const value = await scenario(t, { action: 'admit' });
  assert.equal(value.status, 0); assert.equal(value.admitted, 1); assert.ok(value.events.includes('administrator-input-received'));
});
for (const fault of ['sql-empty', 'sql-nul', 'sql-error']) test(`administrator ${fault} cannot advertise admission`, async t => {
  const value = await scenario(t, { action: 'admit', fault }); assert.notEqual(value.status, 0); assert.equal(value.admitted, 0);
});
