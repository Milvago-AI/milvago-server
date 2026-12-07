import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp,mkdir,copyFile,chmod,writeFile,readFile,rm,access,readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fixture,environment,composeFixture } from './backup-test-fixtures.mjs';

const engine=String.raw`
import assert from 'node:assert/strict';
import { readFile,writeFile,appendFile,unlink,readdir,access } from 'node:fs/promises';
import { randomBytes,createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const root=process.env.QA_ROOT,args=process.argv.slice(2),fault=process.env.QA_FAULT,source=root+'/source',image='sha256:'+'2'.repeat(64);
const record=value=>appendFile(root+'/events',JSON.stringify(value)+'\n');
const path=cid=>root+'/objects/'+cid;
const exists=async file=>{try{await access(file);return true;}catch{return false;}};
const load=async cid=>JSON.parse(await readFile(path(cid),'utf8'));
const save=(cid,value)=>writeFile(path(cid),JSON.stringify(value));
const input=async()=>{const parts=[];let n=0;for await(const bytes of process.stdin){n+=bytes.length;assert.ok(n<=262144);parts.push(bytes);}return Buffer.concat(parts,n);};
try {
  if(args[0]==='seed') {
    const [cid,owner,network,user,name,running]=args.slice(1);
    await save(cid,{image,owner,network,user,name,running:running==='true',exit:0,operation:'binary-digest'});
  }else if(args[0]==='image')process.stdout.write(image+'\n');
  else if(args[0]==='ps') {
    if(fault==='query-failure')throw Error('query');
    const filter=args.at(-1);
    for(const cid of await readdir(root+'/objects')) {
      const state=await load(cid);
      if(filter==='id='+cid||filter==='name=^/'+state.name+'$')process.stdout.write(cid+'\n');
    }
  }else if(args[0]==='inspect') {
    const cid=args.at(-1),state=await load(cid),format=args[args.indexOf('--format')+1];
    if(fault==='inspect-failure')throw Error('inspect');
    if(fault==='inspect-removal-race'){await unlink(path(cid));throw Error('removed');}
    if(format.includes('.State.ExitCode'))process.stdout.write([String(state.running),state.running?'42':'0',String(state.exit),String(fault==='oom'),''].join('|'));
    else {
      const values=[cid,state.image,state.owner,state.network,state.logging??'none',state.user,'/'+state.name,String(state.running),state.running?'42':'0'];
      const index={'foreign-image':1,'foreign-owner':2,'foreign-network':3,'foreign-log':4,'foreign-user':5,'foreign-name':6}[fault];
      if(index!==undefined)values[index]='foreign';
      if(fault==='inconsistent-pid')values[8]='0';
      process.stdout.write(values.join('|'));
    }
  }else if(args[0]==='stop') {
    const cid=args.at(-1),state=await load(cid);await record(['stop',cid]);
    if(!['stop-failure','still-running'].includes(fault)){state.running=false;await save(cid,state);}
    if(['stop-failure','lost-stop-ack'].includes(fault))process.exitCode=1;
  }else if(args[0]==='rm') {
    const cid=args.at(-1);await record(['remove',cid]);
    if(fault!=='remove-failure')await unlink(path(cid));
    if(['remove-failure','lost-remove-ack'].includes(fault))process.exitCode=1;
  }else if(args[0]==='run') {
    const name=args[args.indexOf('--name')+1],owner=args[args.indexOf('--label')+1].split('=')[1];
    const directory=root+'/outer/backup-workers/task-'+owner;
    assert.ok(await exists(directory+'/intent'));assert.equal(name,'mvb-'+owner);assert.ok(args.includes('--cidfile'));
    for(const flag of ['--rm','--network=none','--read-only','--log-driver=none','--cap-drop=ALL','--security-opt=no-new-privileges'])assert.ok(args.includes(flag));
    assert.ok(!args.some(value=>value.includes('docker.sock')||value.includes('synthetic-private-marker')));
    if(fault==='unknown-node-create'){process.exitCode=125;process.exit();}
    const cid=randomBytes(32).toString('hex'),user=args[args.indexOf('--user')+1];
    await writeFile(args[args.indexOf('--cidfile')+1],cid,{mode:0o600,flag:'wx'});
    await save(cid,{image,owner,network:'none',user,name,running:true,exit:0});
    const command=args.at(-1),module=args.find(value=>value.startsWith('/source/scripts/backup-install-'));
    const pairs=args.slice(args.lastIndexOf('-i')+1,args.indexOf('timeout')).map(value=>{const index=value.indexOf('=');return [value.slice(0,index),value.slice(index+1)];});
    const variables=Object.fromEntries(pairs);await record(['node',command]);
    if(fault==='node-timeout'){process.exitCode=124;process.exit();}
    if(module.endsWith('-state.mjs')) {
      const api=await import(pathToFileURL(source+'/scripts/backup-install-state.mjs'));
      if(command==='acquire')process.stdout.write(await api.acquireBackupInstallation(root+'/state')+'\n');
      else if(command==='configure') {
        const result=await api.configureBackupInstallation(root+'/state',{image:variables.MILVAGO_BACKUP_IMAGE,nativeDigest:variables.MILVAGO_BACKUP_RUNTIME_ID},variables.MILVAGO_BACKUP_LOCK,variables.MILVAGO_BACKUP_GENERATION);
        process.stdout.write(result.deployment.generation+'\n'+result.phase+'\n');
      }else if(command==='verify')await api.verifyBackupInstallation(root+'/state',JSON.parse(await readFile(root+'/deployment')),variables.MILVAGO_BACKUP_LOCK);
      else if(command==='release')await api.releaseBackupInstallation(root+'/state',variables.MILVAGO_BACKUP_LOCK);
      else throw Error('command');
    }else {
      const api=await import(pathToFileURL(source+'/scripts/backup-install-input.mjs'));
      if(command==='client-material')process.stdout.write(await api.readBackupClientFile(root+'/client'));
      else if(command==='authentication-script')process.stdout.write('synthetic-public-authentication-script');
      else if(command==='plan-model') {
        const bytes=await input(),model=JSON.parse(bytes),result=api.validateInstallBackupModel(bytes,JSON.parse(await readFile(root+'/deployment')));
        const names=['application','identity','maintenance','projector','partitions','migrate','exports','backup-scheduler','backup-initial-cycle','backup-initial-check'];
        process.stdout.write([result.project,...names.filter(name=>Object.hasOwn(model.services,name))].join('\n')+'\n');
      }else throw Error('command');
    }
    await unlink(path(cid));
  }else if(args[0]==='compose') {
    const operation=args.find(value=>['run','config','up','stop','exec'].includes(value));
    if(operation==='config')process.stdout.write(await readFile(root+'/model'));
    else if(operation==='run') {
      assert.equal((await input()).length,0);
      for(const flag of ['--detach','-T','--interactive=true','--no-deps'])assert.ok(args.includes(flag));
      assert.equal(args[args.indexOf('--pull')+1],'never');assert.equal(args[args.indexOf('--entrypoint')+1],'/milvago-backup');
      const name=args[args.indexOf('--name')+1],owner=args[args.indexOf('--label')+1].split('=')[1],command=args.at(-1),service=args.at(-4);
      assert.equal(args.at(-3),'acknowledged-install');assert.equal(args.at(-2),owner);
      assert.ok(await exists(root+'/outer/backup-workers/task-'+owner+'/intent'));
      if(fault==='unknown-compose-create'){process.exitCode=125;process.exit();}
      const cid=randomBytes(32).toString('hex'),network=['backup-stanza','backup-initial-cycle','backup-initial-check'].includes(service)?'fixture-backup_backup-egress':'none';
      await save(cid,{image,owner,network,user:'999:999',name,running:true,exit:0,operation:command,service});
      await record(['created',service]);process.stdout.write(cid+'\n');
    }else if(operation==='exec') {
      if(args.at(-1)==='-s')await input();
      else {
        const user=args[args.indexOf('--user')+1],host=args[args.indexOf('-h')+1],database=args[args.indexOf('-d')+1];
        if(user==='999:999'&&host==='/var/run/postgresql'&&database==='milvago')process.stdout.write('1\n');else process.exitCode=2;
      }
    }else {await record(['compose',operation,args.at(-1)]);}
  }else if(args[0]==='attach') {
    const cid=args.at(-1),state=await load(cid),bytes=await input(),frame=Buffer.from('MILVAGO-INSTALL-ACK/1 '+state.owner+' '+state.operation+'\n');
    assert.equal((await readFile(root+'/outer/backup-workers/task-'+state.owner+'/cid','utf8')),cid);
    assert.ok(bytes.subarray(0,frame.length).equals(frame));
    const payload=bytes.subarray(frame.length);
    if(state.service==='backup-client-bootstrap')assert.deepEqual(payload,await readFile(root+'/client'));else assert.equal(payload.length,0);
    await record(['ack',state.service,createHash('sha256').update(payload).digest('hex')]);
    if(fault==='attach-failure'){process.exitCode=124;process.exit();}
    if(state.operation==='binary-digest')process.stdout.write(JSON.parse(await readFile(root+'/deployment')).nativeDigest+'\n');
    if(state.operation==='probe-client')process.stdout.write('MILVAGO-BACKUP-CLIENT/1 unavailable\n');
    if(fault!=='early-attach-return')state.running=false;
    await save(cid,state);
  }else if(args[0]==='wait') {
    const cid=args.at(-1),state=await load(cid);await record(['wait',state.service]);
    if(fault==='wait-failure'){process.exitCode=1;process.exit();}
    state.running=false;state.exit=fault==='native-failure'?7:0;await save(cid,state);process.stdout.write(String(state.exit)+'\n');
  }else throw Error('unexpected operation');
}catch{process.exitCode=1;}
`;

async function workspace(fault,program,check) {
  const root=await mkdtemp(join(tmpdir(),'backup-worker-journal-'));
  try {
    for(const name of ['outer','state','objects','source/scripts','source/deploy'])await mkdir(join(root,name),{recursive:true,mode:0o700});
    for(const name of ['backup-install.sh','backup-install-workers.sh','backup-install-state.mjs','backup-install-input.mjs',
      'backup-deployment.mjs','postgres-native-model.mjs','pgbackrest-policy.mjs','backup-authentication.mjs']) {
      await copyFile(new URL(name,import.meta.url),join(root,'source/scripts',name));await chmod(join(root,'source/scripts',name),0o644);
    }
    for(const name of ['postgres-backup-auth-prepare.sh','postgres-backup-auth-preflight.sql','postgres-backup-auth-check.sql','postgres-backup-hba.conf','postgres-backup-ident.conf','postgres-backup-role.sql']) {
      await copyFile(new URL('../deploy/'+name,import.meta.url),join(root,'source/deploy',name));await chmod(join(root,'source/deploy',name),0o644);
    }
    const deployment=environment(),{model}=composeFixture();model.services.application={environment:{SYNTHETIC_PRIVATE:'synthetic-private-marker'}};model.services.identity={};
    await writeFile(join(root,'deployment'),JSON.stringify(deployment));await writeFile(join(root,'model'),JSON.stringify(model));
    await writeFile(join(root,'client'),JSON.stringify(fixture())+'\n',{mode:0o600});
    await writeFile(join(root,'engine.mjs'),engine);
    const base=String.raw`set -euo pipefail
source "$QA_ROOT/source/scripts/backup-install.sh"
source "$QA_ROOT/source/scripts/backup-install-workers.sh"
mvb_engine=("$QA_NODE" -- "$QA_ROOT/engine.mjs")
mvb_source="$QA_ROOT/source"
mvb_state="$QA_ROOT/state"
mvb_node_image=sha256:$(printf '2%.0s' {1..64})
mvb_compose=(-f /fixture/compose.yaml)
mvb_lock=''
mvb_client_file="$QA_ROOT/client"
mvb_authenticated_image=$MILVAGO_BACKUP_IMAGE
mvb_worker_model_admitted=1
mvb_project=fixture-backup
core_image=sha256:$(printf '2%.0s' {1..64})
core_cid=$(printf 'c%.0s' {1..64})
core_user="$(id -u):$(id -g)"
open(){ mvb_worker_journal_open "$QA_ROOT/outer"; }
seed(){ "$QA_NODE" -- "$QA_ROOT/engine.mjs" seed "$core_cid" "$mvb_task_nonce" none "$core_user" "$mvb_task_name" true; }
begin(){ mvb_worker_begin unit-task "$core_image" none "$core_user"; }
configure(){ mvb_lock=$(mvb_node state acquire);mvb_node state configure > /dev/null; }
`;
    await writeFile(join(root,'run.sh'),base+program);
    const result=spawnSync('/bin/bash',[join(root,'run.sh')],{env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,
      QA_ROOT:root,QA_NODE:process.execPath,QA_FAULT:fault,MILVAGO_BACKUP_IMAGE:deployment.image,
      MILVAGO_BACKUP_RUNTIME_ID:deployment.nativeDigest,MILVAGO_BACKUP_GENERATION:deployment.generation},encoding:'utf8',timeout:20000,maxBuffer:32768});
    assert.ok(!result.error);assert.equal(result.stdout,'');assert.equal(result.stderr,'');
    const exists=async name=>{try{await access(join(root,name));return true;}catch{return false;}};
    const events=await exists('events')?(await readFile(join(root,'events'),'utf8')).trim().split('\n').map(JSON.parse):[];
    await check({root,result,exists,events});
  }finally{await rm(root,{recursive:true,force:true});}
}
const finish=String.raw`
if mvb_worker_journal_cleanup && mvb_worker_journal_close;then printf ok > "$QA_ROOT/closed";else printf retained > "$QA_ROOT/retained";fi
`;

test('a private journal opens and closes without exposing private paths or credentials in its records',()=>workspace('',String.raw`
open
begin
cp "$mvb_task_directory/intent" "$QA_ROOT/public-intent"
mvb_worker_acknowledge "$core_cid"
`+finish,async({root,result,exists})=>{
  assert.equal(result.status,0);assert.ok(await exists('closed'));
  const text=await readFile(join(root,'public-intent'),'utf8');assert.ok(!text.includes(root)&&!text.includes('synthetic-private-marker'));
}));

test('a missing or truncated CID never becomes absence even when Docker currently lists no matching task',async()=>{
  for(const truncated of [false,true])await workspace('',String.raw`
open
begin
`+(truncated?String.raw`printf partial > "$mvb_task_cid_file"
`:``)+finish,async({exists})=>{assert.ok(await exists('retained'));assert.ok(await exists('outer/backup-workers/owner'));});
});

test('a preplanned nonce is bound to the durable intent and cannot reuse an existing task',()=>workspace('',String.raw`
open
planned=$(printf 'd%.0s' {1..64})
mvb_worker_begin identity-install "$core_image" none "$core_user" "$planned"
[[ "$mvb_task_nonce" == "$planned" && "$mvb_task_name" == "mvb-$planned" ]]
[[ "$(cat "$mvb_task_directory/intent")" == *"owner=$planned" ]]
if mvb_worker_begin identity-install "$core_image" none "$core_user" "$planned" 2>/dev/null;then exit 1;fi
for invalid in image/png 0000000000000000000000000000000000000000000000000000000000000000;do
 if mvb_worker_begin identity-install "$core_image" none "$core_user" "$invalid";then exit 1;fi
done
`+finish,async({result,exists})=>{
 assert.equal(result.status,0);assert.ok(await exists('retained'));
 assert.ok(await exists('outer/backup-workers/task-'+ 'd'.repeat(64)+'/intent'));
}));

test('known live tasks stop before removal while lost stop or remove acknowledgements reconcile from state',async()=>{
  for(const fault of ['','lost-stop-ack','lost-remove-ack','inspect-removal-race'])await workspace(fault,String.raw`
open
begin
mvb_worker_acknowledge "$core_cid"
seed
`+finish,async({exists,events})=>{
    assert.ok(await exists('closed'));
    if(!fault||fault==='lost-stop-ack')assert.ok(events.findIndex(value=>value[0]==='stop')<events.findIndex(value=>value[0]==='remove'));
  });
});

test('foreign immutable tuples and inconsistent process state are never stopped or removed',async()=>{
  for(const fault of ['foreign-image','foreign-owner','foreign-network','foreign-log','foreign-user','foreign-name','inconsistent-pid'])await workspace(fault,String.raw`
open
begin
mvb_worker_acknowledge "$core_cid"
seed
`+finish,async({exists,events})=>{assert.ok(await exists('retained'));assert.deepEqual(events,[]);});
});

test('uncertain stop, inspection, query or surviving removal retains the journal owner',async()=>{
  for(const fault of ['stop-failure','still-running','remove-failure','inspect-failure','query-failure'])await workspace(fault,String.raw`
open
begin
mvb_worker_acknowledge "$core_cid"
seed
`+finish,async({exists})=>{assert.ok(await exists('retained'));assert.ok(await exists('outer/backup-workers/owner'));});
});

test('unsafe CID files and malformed or linked receipts are retained before Docker is queried',async()=>{
  for(const fault of ['mode','link','symlink','fifo','bad-intent'])await workspace(fault,String.raw`
open
begin
mvb_worker_acknowledge "$core_cid"
case "$QA_FAULT" in
  mode) chmod 666 "$mvb_task_cid_file" ;;
  link) ln "$mvb_task_cid_file" "$mvb_task_directory/alias" ;;
  symlink) mv "$mvb_task_cid_file" "$mvb_task_directory/alias";ln -s "$mvb_task_directory/alias" "$mvb_task_cid_file" ;;
  fifo) rm "$mvb_task_cid_file";mkfifo "$mvb_task_cid_file" ;;
  bad-intent) printf malformed > "$mvb_task_directory/intent" ;;
esac
`+finish,async({exists,events})=>{assert.ok(await exists('retained'));assert.ok(await exists('outer/backup-workers/owner'));assert.deepEqual(events,[]);});
});

test('invalid phase, image, host networking or user coordinates cannot create a task intent',()=>workspace('',String.raw`
open
if mvb_worker_begin ../foreign "$core_image" none "$core_user";then exit 2;fi
if mvb_worker_begin valid-task image/png none "$core_user";then exit 3;fi
if mvb_worker_begin valid-task "$core_image" host "$core_user";then exit 4;fi
if mvb_worker_begin valid-task "$core_image" none root;then exit 5;fi
mvb_worker_journal_close
`,async({result,exists})=>{assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));}));

test('a public read-only-by-others CID remains safe inside its private task directory without elevated file operations',()=>workspace('',String.raw`
open
begin
mvb_worker_acknowledge "$core_cid"
chmod 644 "$mvb_task_cid_file"
seed
`+finish,async({result,exists})=>{assert.equal(result.status,0);assert.ok(await exists('closed'));}));

test('the host journal cannot be nested in an anchor mounted writable inside a state helper',()=>workspace('',String.raw`
mvb_state="$QA_ROOT/outer"
if open;then exit 2;fi
mkdir -m 700 "$QA_ROOT/outer/nested"
if mvb_worker_journal_open "$QA_ROOT/outer/nested";then exit 3;fi
ln -s "$QA_ROOT/outer" "$QA_ROOT/state-alias"
mvb_state="$QA_ROOT/state-alias"
if open;then exit 4;fi
`,async({result,exists})=>{assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));}));

test('unknown extra entries and inherited subprocesses cannot remove a journal owner',()=>workspace('',String.raw`
open
if (mvb_worker_journal_close);then exit 2;fi
printf unexpected > "$mvb_journal_directory/unexpected"
`+finish,async({exists})=>{assert.ok(await exists('retained'));assert.ok(await exists('outer/backup-workers/owner'));}));

test('cleanup contains other known tasks even when one create remains unacknowledged',()=>workspace('',String.raw`
open
begin
begin
mvb_worker_acknowledge "$core_cid"
seed
`+finish,async({root,exists,events})=>{
  assert.ok(await exists('retained'));assert.ok(events.some(value=>value[0]==='remove'));
  assert.equal((await readdir(join(root,'outer/backup-workers'))).filter(name=>name.startsWith('task-')).length,1);
}));

test('real state APIs acquire and release through acknowledged Node workers before journal closure',()=>workspace('',String.raw`
open
mvb_lock=$(mvb_node state acquire)
mvb_node state configure > "$QA_ROOT/descriptor"
mvb_cleanup
`,async({root,result,exists,events})=>{
  assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));assert.ok(!await exists('state/startup.lock'));
  assert.equal(JSON.parse(await readFile(join(root,'state/backup-initialized.json'),'utf8')).phase,'pending');
  assert.deepEqual(events.filter(value=>value[0]==='node').map(value=>value[1]),['acquire','configure','release']);
}));

test('an unacknowledged Node create keeps the journal even without a returned backup nonce',()=>workspace('unknown-node-create',String.raw`
open
mvb_acquisition_uncertain=1
if mvb_lock=$(mvb_node state acquire);then exit 2;fi
if mvb_cleanup;then exit 3;fi
`,async({result,exists})=>{assert.equal(result.status,0);assert.ok(await exists('outer/backup-workers/owner'));}));

test('an unrecognized journal entry prevents release of the acquired private backup lock',()=>workspace('',String.raw`
open
configure
printf unknown > "$mvb_journal_directory/orphan-receipt"
if mvb_cleanup;then exit 2;fi
[[ -d "$mvb_state/startup.lock" && -f "$mvb_journal_directory/owner" ]]
`,async({result,exists,events})=>{assert.equal(result.status,0);assert.ok(await exists('state/startup.lock'));assert.ok(!events.some(value=>value[0]==='node'&&value[1]==='release'));}));

test('Compose receives its ACK only after CID persistence and client material stays byte-identical',()=>workspace('early-attach-return',String.raw`
open
configure
mvb_node input client-material | mvb_job 40 backup-client-bootstrap
mvb_cleanup
`,async({result,exists,events})=>{
  assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));
  assert.ok(events.some(value=>value[0]==='ack'));assert.ok(events.some(value=>value[0]==='wait'));
}));

test('failed attach, wait, native exit or OOM never returns a successful Compose task',async()=>{
  for(const fault of ['attach-failure','wait-failure','native-failure','oom'])await workspace(fault,String.raw`
open
configure
if mvb_job 40 backup-runtime-install binary-digest > "$QA_ROOT/digest";then exit 2;fi
mvb_cleanup
`,async({result,exists})=>{assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));});
});

test('a typed client probe is accepted only after successful ACK, wait, exit and quiescence',async()=>{
  for(const fault of ['','attach-failure','wait-failure','native-failure','oom'])await workspace(fault,String.raw`
open
configure
status=0
probe=$(mvb_job 40 backup-credentials-check probe-client) || status=$?
if [[ -z "$QA_FAULT" ]];then [[ "$status" == 0 && "$probe" == 'MILVAGO-BACKUP-CLIENT/1 unavailable' ]];
else [[ "$status" != 0 ]];fi
mvb_cleanup
`,async({result,exists,events})=>{
    assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));
    assert.ok(events.some(row=>row[0]==='ack'&&row[1]==='backup-credentials-check'));
  });
});

test('an unknown Compose create never receives input or allows journal closure',()=>workspace('unknown-compose-create',String.raw`
open
configure
if mvb_job 40 backup-runtime-install binary-digest;then exit 2;fi
if mvb_cleanup;then exit 3;fi
`,async({result,exists,events})=>{assert.equal(result.status,0);assert.ok(await exists('outer/backup-workers/owner'));assert.ok(await exists('state/startup.lock'));assert.ok(!events.some(value=>value[0]==='ack'));}));

test('a Compose task requires the acquired backup nonce before any create request',()=>workspace('',String.raw`
open
if mvb_job 40 backup-runtime-install binary-digest;then exit 2;fi
mvb_worker_journal_close
`,async({result,exists,events})=>{assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));assert.deepEqual(events,[]);}));

test('a complete mocked preparation journals Node and Compose workers through verification and releases both locks',()=>workspace('',String.raw`
mvb_receipts_parent="$QA_ROOT/outer"
mvb_prepare
[[ "$mvb_phase" == pending ]]
mvb_cleanup
`,async({root,result,exists,events})=>{
  assert.equal(result.status,0);assert.ok(!await exists('outer/backup-workers'));assert.ok(!await exists('state/startup.lock'));
  assert.equal(JSON.parse(await readFile(join(root,'state/backup-initialized.json'),'utf8')).phase,'verified');
  assert.ok(events.some(value=>value[0]==='ack'&&value[1]==='backup-initial-cycle'));
  assert.ok(events.some(value=>value[0]==='ack'&&value[1]==='backup-initial-check'));
}));
