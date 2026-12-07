import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, chmod, mkdir, writeFile, readFile, rm, access, copyFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fixture, composeFixture, environment } from './backup-test-fixtures.mjs';

const source = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
const nodeImage = 'sha256:' + 'a'.repeat(64);
const fakeEngine = String.raw`
import assert from 'node:assert/strict';
import { readFile, writeFile, appendFile, access } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const root = process.env.QA_ROOT, source = process.env.QA_SOURCE;
const args = process.argv.slice(2);
const load = name => import(pathToFileURL(source + '/scripts/' + name));
const settings = JSON.parse(await readFile(root + '/settings.json', 'utf8'));
const coordinates = settings.deployment;
const record = value => appendFile(root + '/calls.jsonl', JSON.stringify(value) + '\n');
const fail = code => { process.exit(code); };
const input = async () => { const parts=[]; for await (const c of process.stdin) parts.push(c); return Buffer.concat(parts); };
const moduleIndex = args.findIndex(value => value.startsWith('/source/scripts/backup-install-'));
if (args[0] === 'ps') {
  if (settings.fault === 'foreign-container' && args.includes('name=^/mvb-' + settings.lockPrefix + '-job$')) process.stdout.write('e'.repeat(12));
} else if (args[0] === 'inspect') {
  const format = args[args.indexOf('--format') + 1], id = args.at(-1);
  if (id === 'e'.repeat(12)) process.stdout.write('foreign-image|foreign-owner');
  else if (format.includes('com.docker.compose.project')) process.stdout.write(settings.project + '|' + (id === '1'.repeat(12) ? 'backup-initial-cycle' : 'backup-initial-check'));
  else if (format.includes('.State.Running')) process.stdout.write(settings.fault === 'worker-uncontained' ? 'true|99' : 'false|0');
  else assert.fail('unexpected inspect');
} else if (args[0] === 'run' && moduleIndex >= 0) {
  for (const value of ['--rm','--read-only','--network=none','--log-driver=none','--cap-drop=ALL','--security-opt=no-new-privileges','--memory=128m','--memory-swap=128m','--cpus=0.5','--pids-limit=32']) assert.ok(args.includes(value), value);
  assert.ok(!args.some(value => value.includes('docker.sock')));
  const marker = args.lastIndexOf('-i'), values = {};
  assert.equal(args[marker - 2], '--entrypoint=/usr/bin/env');
  for (let index = marker + 1; args[index] !== 'timeout'; index++) {
    const [key, ...rest] = args[index].split('=');
    assert.ok(['PATH','HOME','TMPDIR','MILVAGO_BACKUP_IMAGE','MILVAGO_BACKUP_RUNTIME_ID','MILVAGO_BACKUP_GENERATION','MILVAGO_BACKUP_LOCK'].includes(key));
    values[key] = rest.join('=');
  }
  const command = args.at(-1), module = args[moduleIndex];
  await record(['node', command]);
  if (module.endsWith('-state.mjs')) {
    const api = await load('backup-install-state.mjs');
    const directory = root + '/state';
    if (command === 'acquire') {
      const token = await api.acquireBackupInstallation(directory);
      settings.lockPrefix = token.slice(0, 20);
      await writeFile(root + '/settings.json', JSON.stringify(settings));
      process.stdout.write(token + '\n');
    } else if (command === 'configure') {
      const result = await api.configureBackupInstallation(directory, { image: values.MILVAGO_BACKUP_IMAGE,
        nativeDigest: values.MILVAGO_BACKUP_RUNTIME_ID }, values.MILVAGO_BACKUP_LOCK, values.MILVAGO_BACKUP_GENERATION);
      settings.deployment.generation = result.deployment.generation;
      await writeFile(root + '/settings.json', JSON.stringify(settings));
      process.stdout.write(result.deployment.generation + '\n' + result.phase + '\n');
    } else if (command === 'verify') await api.verifyBackupInstallation(directory, coordinates, values.MILVAGO_BACKUP_LOCK);
    else if (command === 'release') await api.releaseBackupInstallation(directory, values.MILVAGO_BACKUP_LOCK);
    else assert.fail('unexpected state command');
  } else {
    const api = await load('backup-install-input.mjs');
    if (command === 'client-material') process.stdout.write(await api.readBackupClientFile(root + '/client.json'));
    else if (command === 'authentication-script') {
      const { backupAuthenticationScript } = await load('backup-authentication.mjs');
      process.stdout.write(await backupAuthenticationScript());
    } else if (command === 'plan-model') {
      const bytes = await input(), result = api.validateInstallBackupModel(bytes, coordinates);
      const model = JSON.parse(bytes.toString('utf8'));
      const allowed = ['application','identity','maintenance','projector','partitions','migrate','schema-migrate','historical-worker','historical-maintenance','identity-maintenance','exports','backup-scheduler','backup-initial-check','backup-initial-cycle'];
      process.stdout.write([result.project,...allowed.filter(name => Object.hasOwn(model.services,name))].join('\n') + '\n');
    } else assert.fail('unexpected input command');
  }
} else if (args[0] === 'compose') {
  const operation = args.find(value => ['config','run','stop','up','exec','ps'].includes(value));
  await record(['compose', operation, ...args.slice(args.indexOf(operation) + 1)]);
  if (operation === 'config') {
    const model = JSON.parse(await readFile(root + '/model.json', 'utf8'));
    if (settings.fault === 'invalid-model') model.services['backup-client-bootstrap'].privileged = true;
    process.stdout.write(JSON.stringify(model));
  } else if (operation === 'run') {
    const service = args.find(value => ['backup-runtime-install','backup-client-bootstrap','backup-credentials-check','backup-spool-prepare','backup-stanza'].includes(value));
    if (args.at(-1) === 'binary-digest') process.stdout.write((settings.fault === 'wrong-native' ? 'f'.repeat(64) : coordinates.nativeDigest) + '\n');
    if (service === 'backup-client-bootstrap') {
      const bytes = await input();
      if (!bytes.length) fail(1);
      assert.ok(bytes.includes(Buffer.from('pgbackrest.conf')));
      const digest=createHash('sha256').update(bytes).digest('hex');
      try{if(await readFile(root+'/material.sha256','utf8')!==digest)fail(1);}
      catch(error){if(error.code!=='ENOENT')throw error;await writeFile(root+'/material.sha256',digest);}
    }
    if (service === 'backup-credentials-check') {
      let present=true;try{await access(root+'/material.sha256');}catch{present=false;}
      if(args.at(-1)==='probe-client'){
        if(settings.fault==='client-check-uncertain')fail(124);
        if(settings.fault==='client-check-transport-failure')fail(1);
        if(settings.fault==='client-check-malformed')process.stdout.write('MILVAGO-BACKUP-CLIENT/1 unknown\n');
        else process.stdout.write('MILVAGO-BACKUP-CLIENT/1 '+(present&&settings.fault!=='client-check-invalid'?'ready':'unavailable')+'\n');
      }else if(!present||settings.fault==='client-check-invalid')fail(1);
    }
  } else if (operation === 'up') {
    const service = args.at(-1);
    if (['backup-initial-cycle','backup-initial-check'].includes(service)) {
      assert.ok(args.includes('--no-deps') && args.includes('--force-recreate') && args.includes('--exit-code-from'));
      const state = JSON.parse(await readFile(root + '/state/backup-initialized.json', 'utf8'));
      assert.equal(state.phase, 'pending');
      if (settings.fault === 'cycle-failure' && service === 'backup-initial-cycle') fail(1);
      if (['check-failure','worker-uncontained'].includes(settings.fault) && service === 'backup-initial-check') fail(124);
    }
    if (service === 'database') {
      assert.ok(args.includes('--no-deps'));
      const state = JSON.parse(await readFile(root + '/state/backup-initialized.json', 'utf8'));
      assert.ok(['pending','verified'].includes(state.phase));
    }
    if (service === 'backup-scheduler') {
      const state = JSON.parse(await readFile(root + '/state/backup-initialized.json', 'utf8'));
      assert.equal(state.phase, 'verified');
    }
  } else if (operation === 'exec') {
    if (args.at(-1) === '-s') {
      const bytes = await input();
      assert.ok(bytes.includes(Buffer.from('postgres-backup-role.sql')));
    } else {
      assert.equal(args.at(-1), 'SELECT 1');
      const user = args[args.indexOf('--user') + 1], host = args[args.indexOf('-h') + 1], database = args[args.indexOf('-d') + 1];
      if (user !== '999:999' || host !== '/var/run/postgresql' || database !== 'milvago') fail(settings.fault === 'negative-probe-sql-error' ? 1 : 2);
      process.stdout.write('1\n');
    }
  } else if (operation === 'ps') {
    process.stdout.write((args.at(-1) === 'backup-initial-cycle' ? '1' : '2').repeat(12));
  } else assert.equal(operation, 'stop');
} else assert.fail('unexpected engine invocation');
`;

async function workspace(check) {
  const root = await mkdtemp(join(tmpdir(), 'milvago-backup-coordinator-'));
  try {
    const trustedSource=join(root,'source');
    for(const directory of ['scripts','deploy'])await mkdir(join(trustedSource,directory),{recursive:true,mode:0o700});
    const assets=['scripts/backup-install.sh',...['backup-install-state.mjs','backup-install-input.mjs','backup-deployment.mjs','postgres-native-model.mjs',
      'pgbackrest-policy.mjs','backup-authentication.mjs'].map(name=>'scripts/'+name),
      ...['postgres-backup-auth-prepare.sh','postgres-backup-auth-preflight.sql','postgres-backup-auth-check.sql',
        'postgres-backup-hba.conf','postgres-backup-ident.conf','postgres-backup-role.sql'].map(name=>'deploy/'+name)];
    for(const name of assets){await copyFile(join(source,name),join(trustedSource,name));await chmod(join(trustedSource,name),0o644);}
    await mkdir(join(root, 'state'), { mode: 0o700 });
    const deployment = environment(), { model } = composeFixture();
    model.services.application = { environment: { SYNTHETIC_PRIVATE: 'synthetic-private-marker' } };
    model.services.identity = {};
    await writeFile(join(root, 'model.json'), JSON.stringify(model));
    await writeFile(join(root, 'settings.json'), JSON.stringify({ deployment, project: model.name }));
    await writeFile(join(root, 'client.json'), JSON.stringify(fixture()) + '\n', { mode: 0o600 });
    await writeFile(join(root, 'fake-engine.mjs'), fakeEngine);
    const syntax = spawnSync(process.execPath, ['--check', join(root, 'fake-engine.mjs')], {
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root }, timeout: 3000, encoding: 'utf8', maxBuffer: 8192,
    });
    assert.equal(syntax.status, 0, syntax.stderr);
    const script = String.raw`set -euo pipefail
source "$QA_SOURCE/scripts/backup-install.sh"
mvb_engine=("$QA_NODE" -- "$QA_ROOT/fake-engine.mjs")
mvb_source=$QA_SOURCE
mvb_state="$QA_ROOT/state"
mvb_node_image=$QA_NODE_IMAGE
mvb_client_file=$QA_CLIENT_FILE
mvb_authenticated_image=$MILVAGO_BACKUP_IMAGE
mvb_compose=(--env-file /fixture/env -f /fixture/compose.yaml -f /fixture/compose.backup.yaml --profile backup --profile backup-prepare --profile backup-observe)
mvb_lock=''
trap 'result=$?; if ! mvb_cleanup; then exit 1; fi; exit "$result"' EXIT
trap 'exit 1' HUP INT TERM
if mvb_prepare; then
  printf 'application callback\n' >> "$QA_ROOT/callback"
else
  exit 1
fi
`;
    await writeFile(join(root, 'run.sh'), script);
    const execute = (options = {}) => spawnSync('/bin/bash', [join(root, 'run.sh')], {
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root,
        QA_ROOT: root, QA_SOURCE: trustedSource, QA_NODE: process.execPath, QA_NODE_IMAGE: nodeImage,
        QA_CLIENT_FILE: options.bootstrap ? join(root, 'client.json') : '',
        MILVAGO_BACKUP_IMAGE: deployment.image, MILVAGO_BACKUP_RUNTIME_ID: deployment.nativeDigest,
        MILVAGO_BACKUP_GENERATION: deployment.generation,
        ...options.env }, timeout: 20000, encoding: 'utf8', maxBuffer: 32768,
    });
    await check({ root, deployment, execute });
  } finally { await rm(root, { recursive: true, force: true }); }
}
const calls = async root => (await readFile(join(root, 'calls.jsonl'), 'utf8')).trim().split('\n').map(JSON.parse);
const state = async root => JSON.parse(await readFile(join(root, 'state/backup-initialized.json'), 'utf8'));
const absent = async path => assert.rejects(access(path), { code: 'ENOENT' });
const setFault = async (root, fault) => {
  const settings = JSON.parse(await readFile(join(root, 'settings.json'), 'utf8'));
  settings.fault = fault;
  await writeFile(join(root, 'settings.json'), JSON.stringify(settings));
};

test('the real backup planner includes a schema-only writer in the drain before database operations',()=>{
  const {model}=composeFixture(),deployment=environment();
  model.services['schema-migrate']={image:'sha256:'+'e'.repeat(64)};
  const result=spawnSync(process.execPath,[fileURLToPath(new URL('backup-install-input.mjs',import.meta.url)),'plan-model'],{
    input:JSON.stringify(model),encoding:'utf8',timeout:5000,maxBuffer:4096,
    env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:tmpdir(),TMPDIR:tmpdir(),MILVAGO_BACKUP_IMAGE:deployment.image,
      MILVAGO_BACKUP_RUNTIME_ID:deployment.nativeDigest,MILVAGO_BACKUP_GENERATION:deployment.generation}});
  assert.ok(!result.error);assert.equal(result.status,0,result.stderr);assert.equal(result.stderr,'');
  assert.equal(result.stdout.split('\n').filter(value=>value==='schema-migrate').length,1);
});

test('the backup coordinator drains the schema-only writer before starting PostgreSQL',()=>workspace(async({root,execute})=>{
  const path=join(root,'model.json'),model=JSON.parse(await readFile(path,'utf8'));
  model.services['schema-migrate']={image:'sha256:'+'e'.repeat(64)};
  model.services['identity-maintenance']={image:'sha256:'+'e'.repeat(64)};
  await writeFile(path,JSON.stringify(model));
  const result=execute({bootstrap:true});assert.equal(result.status,0,result.stderr);
  const records=await calls(root),drain=records.findIndex(row=>row[1]==='stop'&&row.includes('schema-migrate'));
  const database=records.findIndex(row=>row[1]==='up'&&row.includes('database'));
  assert.ok(drain>=0&&database>drain);
  assert.ok(records[drain].includes('identity-maintenance'));
}));

test('real Bash coordinator orders private preparation, writer drain, native gates and callback with no private output', () => workspace(async ({ root, execute }) => {
  const result = execute({ bootstrap: true });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout + result.stderr, '');
  assert.equal((await state(root)).phase, 'verified');
  assert.equal(await readFile(join(root, 'callback'), 'utf8'), 'application callback\n');
  await absent(join(root, 'state/startup.lock'));
  const records = await calls(root);
  const index = predicate => records.findIndex(predicate);
  assert.ok(index(row => row[1] === 'client-material') < index(row => row.includes('database') && row[1] === 'up'));
  assert.ok(index(row => row[1] === 'stop' && row.includes('application')) < index(row => row.includes('database') && row[1] === 'up'));
  assert.ok(index(row => row.at(-1) === 'backup-initial-cycle' && row[1] === 'up') < index(row => row.at(-1) === 'backup-initial-check' && row[1] === 'up'));
  assert.ok(index(row => row[1] === 'verify') < index(row => row.at(-1) === 'backup-scheduler' && row[1] === 'up'));
  assert.ok(!JSON.stringify(records).includes('synthetic-private-marker'));
}));

test('verified restart reuses private material without initial cycle or full file verification', () => workspace(async ({ root, execute }) => {
  assert.equal(execute({ bootstrap: true }).status, 0);
  await writeFile(join(root, 'calls.jsonl'), '');
  const result = execute();
  assert.equal(result.status, 0, result.stderr);
  const records = await calls(root);
  assert.ok(!records.some(row => row[1] === 'client-material' || row[1] === 'verify'
    || row[1] === 'up' && ['backup-initial-cycle','backup-initial-check'].includes(row.at(-1))));
  assert.ok(records.some(row => row.includes('backup-credentials-check')));
}));

test('a verified restart ignores a repeated nonexistent bootstrap path without reopening or replacing private material',()=>workspace(async({root,execute})=>{
  assert.equal(execute({bootstrap:true}).status,0);
  const before=await readFile(join(root,'material.sha256'),'utf8');
  await writeFile(join(root,'calls.jsonl'),'');
  const result=execute({env:{QA_CLIENT_FILE:join(root,'removed-private-input.json')}});
  assert.equal(result.status,0,result.stderr);
  assert.equal(await readFile(join(root,'material.sha256'),'utf8'),before);
  const records=await calls(root);
  assert.ok(!records.some(row=>row[1]==='client-material'||row.includes('backup-client-bootstrap')));
  assert.ok(records.some(row=>row.includes('backup-credentials-check')));
}));

test('a pending retry with admitted existing client material ignores changed or removed bootstrap input and preserves the generation',()=>workspace(async({root,execute})=>{
  await setFault(root,'check-failure');assert.equal(execute({bootstrap:true}).status,1);
  const before=await readFile(join(root,'material.sha256'),'utf8'),deployment=(await state(root)).deployment;
  await setFault(root,null);await writeFile(join(root,'calls.jsonl'),'');
  const result=execute({env:{QA_CLIENT_FILE:join(root,'removed-private-input.json')}});
  assert.equal(result.status,0,result.stderr);assert.equal((await state(root)).phase,'verified');
  assert.equal((await state(root)).deployment,deployment);assert.equal(await readFile(join(root,'material.sha256'),'utf8'),before);
  const records=await calls(root);assert.ok(!records.some(row=>row[1]==='client-material'||row.includes('backup-client-bootstrap')));
}));

test('an uncertain client probe cannot send a bootstrap body or authorize application startup',async()=>{
  for(const fault of ['client-check-uncertain','client-check-transport-failure','client-check-malformed'])await workspace(async({root,execute})=>{
    await setFault(root,'check-failure');assert.equal(execute({bootstrap:true}).status,1);
    await setFault(root,fault);await writeFile(join(root,'calls.jsonl'),'');
    const result=execute({bootstrap:true});assert.equal(result.status,1);assert.equal((await state(root)).phase,'pending');
    assert.ok(!(await calls(root)).some(row=>row[1]==='client-material'||row.includes('backup-client-bootstrap')));
    await absent(join(root,'callback'));
  });
});

test('divergent committed material cannot be replaced when a bootstrap file is supplied again',()=>workspace(async({root,execute})=>{
  await setFault(root,'check-failure');assert.equal(execute({bootstrap:true}).status,1);
  await writeFile(join(root,'material.sha256'),'synthetic-divergent-committed-marker');
  await setFault(root,'client-check-invalid');await writeFile(join(root,'calls.jsonl'),'');
  const result=execute({bootstrap:true});assert.equal(result.status,1);assert.equal((await state(root)).phase,'pending');
  assert.equal(await readFile(join(root,'material.sha256'),'utf8'),'synthetic-divergent-committed-marker');
  await absent(join(root,'callback'));
}));

test('an authenticated software upgrade stages the same key generation and rechecks readiness', () => workspace(async ({ root, deployment, execute }) => {
  assert.equal(execute({ bootstrap: true }).status, 0);
  const prior = JSON.parse((await state(root)).deployment);
  const settings = JSON.parse(await readFile(join(root, 'settings.json'), 'utf8'));
  const next = { ...prior, image: 'sha256:' + 'c'.repeat(64), nativeDigest: 'd'.repeat(64) };
  settings.deployment = next;
  await writeFile(join(root, 'settings.json'), JSON.stringify(settings));
  const { model } = composeFixture();
  for (const [name, job] of Object.entries(model.services)) if (name.startsWith('backup-')) job.image = next.image;
  model.volumes['backup-runtime-public'].name = model.name + '_backup_runtime_' + next.nativeDigest;
  // The production validator checks every job image and generation volume.
  await writeFile(join(root, 'model.json'), JSON.stringify(model));
  const material=await readFile(join(root,'material.sha256'),'utf8');await writeFile(join(root,'calls.jsonl'),'');
  const result = execute({ env: { MILVAGO_BACKUP_IMAGE: next.image, MILVAGO_BACKUP_RUNTIME_ID: next.nativeDigest,
    QA_CLIENT_FILE:join(root,'removed-private-input.json') } });
  assert.equal(result.status, 0, result.stderr);
  assert.equal((await state(root)).deployment, JSON.stringify(next));
  assert.equal(JSON.parse((await state(root)).deployment).generation, deployment.generation);
  assert.equal(await readFile(join(root,'material.sha256'),'utf8'),material);
  assert.ok(!(await calls(root)).some(row=>row[1]==='client-material'||row.includes('backup-client-bootstrap')));
}));

for (const fault of ['cycle-failure','check-failure']) {
  test(fault + ' stops the owned native worker, leaves pending and retries without bypassing readiness', () => workspace(async ({ root, execute }) => {
    await setFault(root, fault);
    assert.equal(execute({ bootstrap: true }).status, 1);
    assert.equal((await state(root)).phase, 'pending');
    await absent(join(root, 'callback'));
    await absent(join(root, 'state/startup.lock'));
    const records = await calls(root), service = fault === 'cycle-failure' ? 'backup-initial-cycle' : 'backup-initial-check';
    assert.ok(records.some(row => row[1] === 'stop' && row.slice(-3).join(',') === '--timeout,15,' + service));
    await setFault(root, null);
    assert.equal(execute().status, 0);
    assert.equal((await state(root)).phase, 'verified');
  }));
}

for (const fault of ['wrong-native','invalid-model','negative-probe-sql-error']) {
  test(fault + ' blocks the application and cannot be mistaken for backup readiness', () => workspace(async ({ root, execute }) => {
    await setFault(root, fault);
    const result = execute({ bootstrap: true });
    assert.equal(result.status, 1);
    assert.equal(result.stdout + result.stderr, '');
    assert.equal((await state(root)).phase, 'pending');
    await absent(join(root, 'callback'));
    const records = await calls(root);
    assert.ok(!records.some(row => row[1] === 'verify'));
    if (fault !== 'negative-probe-sql-error') assert.ok(!records.some(row => row[1] === 'client-material'));
  }));
}

test('uncontained worker failure preserves the lock for investigation and prevents callback', () => workspace(async ({ root, execute }) => {
  await setFault(root, 'worker-uncontained');
  assert.equal(execute({ bootstrap: true }).status, 1);
  assert.equal((await state(root)).phase, 'pending');
  await access(join(root, 'state/startup.lock/owner'));
  await absent(join(root, 'callback'));
  const firstCalls = await calls(root);
  assert.ok(!firstCalls.some(row => row[1] === 'release'));
  assert.equal(execute().status, 1);
  assert.ok(!(await calls(root)).slice(firstCalls.length).some(row => row[0] === 'compose'));
}));

test('foreign named containers are never stopped or removed, and private input is not sent', () => workspace(async ({ root, execute }) => {
  await setFault(root, 'foreign-container');
  assert.equal(execute({ bootstrap: true }).status, 1);
  const records = await calls(root);
  assert.ok(!records.some(row => row[1] === 'client-material' || row[1] === 'verify'));
  assert.ok(!records.some(row => row.includes('foreign-image')));
  await absent(join(root, 'callback'));
  await access(join(root, 'state/startup.lock/owner'));
}));

test('a private file under a non-sticky shared writable parent refuses before lock or Docker access', () => workspace(async ({ root, execute }) => {
  await chmod(root, 0o777);
  try {
    const result = execute({ bootstrap: true });
    assert.equal(result.status, 1);
    assert.equal(result.stdout + result.stderr, '');
    await absent(join(root, 'calls.jsonl'));
    await absent(join(root, 'state/startup.lock'));
    await absent(join(root, 'callback'));
  } finally { await chmod(root, 0o700); }
}));
