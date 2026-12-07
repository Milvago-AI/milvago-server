import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { publicInstallationSourceWorkers } from './public-install-source.mjs';

const engine=String.raw`
import assert from 'node:assert/strict';
import { readFileSync,writeFileSync,appendFileSync,readdirSync,existsSync,unlinkSync } from 'node:fs';
const root=process.env.QA_ROOT,args=process.argv.slice(2),fault=process.env.QA_FAULT,image='sha256:'+'2'.repeat(64),cid='c'.repeat(64);
const object=root+'/object',event=value=>appendFileSync(root+'/events',JSON.stringify(value)+'\n');
try {
 if(args[0]==='image')process.stdout.write(image+'\n');
 else if(args[0]==='run') {
  const nonce=args[args.indexOf('--label')+1].split('=')[1],task=root+'/lock/backup-workers/task-'+nonce;
  assert.match(nonce,/^[a-f0-9]{64}$/);assert.equal(args[args.indexOf('--name')+1],'mvb-'+nonce);
  const intent=readFileSync(task+'/intent','utf8');assert.ok(intent.includes('owner='+nonce));
  assert.ok(!existsSync(task+'/cid'));
  const operation=args[args.indexOf('/bootstrap.mjs')+1];assert.ok(['download','refresh','verify'].includes(operation));
  const network=operation==='download'?'bridge':'none';
  for(const flag of ['--rm','--pull=never','--log-driver=none','--read-only','--network='+network,'--cap-drop=ALL','--security-opt=no-new-privileges','--cpus=1','--pids-limit=32'])assert.ok(args.includes(flag));
  assert.equal(args[args.indexOf('--cidfile')+1],task+'/cid');
  const mounts=args.filter((_,i)=>args[i-1]==='--mount');
  assert.ok(mounts.includes('type=bind,source='+root+'/stage/source-program.mjs,target=/bootstrap.mjs,readonly'));
  assert.equal(mounts.length,operation==='refresh'?3:2);
  assert.ok(!args.some(value=>value.includes('docker.sock')||value.includes('synthetic-private-marker')));
  assert.equal(args[args.indexOf('--entrypoint=/usr/bin/env')+1],image);
  assert.deepEqual(args.slice(args.indexOf('-i')+1,args.indexOf('timeout')),['PATH=/usr/local/bin:/usr/bin:/bin','HOME=/scratch','TMPDIR=/scratch']);
  event(['run',operation,network]);
  if(fault==='lost-cid')process.exit(125);
  writeFileSync(task+'/cid',cid,{mode:0o600,flag:'wx'});
  writeFileSync(object,JSON.stringify({nonce,network,user:args[args.indexOf('--user')+1],running:fault==='timeout'}));
  if(fault==='timeout')process.exit(124);
  const receipt={files:21,sha256:'f'.repeat(64)};
  if(fault==='bad-output')receipt.files=257;
  if(fault==='padded-count')process.stdout.write('{"files":08,"sha256":"'+'f'.repeat(64)+'"}\n');
  else process.stdout.write(JSON.stringify(receipt)+'\n');
 }else if(args[0]==='ps')process.stdout.write(existsSync(object)?cid+'\n':'');
 else if(args[0]==='inspect') {
  const state=JSON.parse(readFileSync(object));
  process.stdout.write([cid,image,fault==='foreign-owner'?'foreign':state.nonce,state.network,'none',state.user,'/mvb-'+state.nonce,String(state.running),state.running?'42':'0'].join('|'));
 }else if(args[0]==='stop') {
  assert.equal(args.at(-1),cid);event(['stop',cid]);
  const state=JSON.parse(readFileSync(object));state.running=false;writeFileSync(object,JSON.stringify(state));
 }else if(args[0]==='rm') {assert.equal(args.at(-1),cid);event(['remove',cid]);unlinkSync(object);}
 else throw Error('unexpected command');
}catch {process.exitCode=1;}
`;

function workspace(operation,fault,check) {
 const root=mkdtempSync(join(tmpdir(),'public-source-worker-'));
 try {
  for(const name of ['lock','stage','stage/source','target'])mkdirSync(join(root,name),{mode:0o700});
  writeFileSync(join(root,'engine.mjs'),engine);
  writeFileSync(join(root,'stage/source-program.mjs'),'// pinned public verifier fixture\n');
  const setup=String.raw`
set -euo pipefail
umask 077
installer_lock="$QA_ROOT/lock"
stage="$QA_ROOT/stage"
root="$QA_ROOT/target"
NODE_IMAGE=sha256:$(printf '2%.0s' {1..64})
SOURCE_COMMIT=$(printf 'a%.0s' {1..40})
SOURCE_FILES=cHVibGljLWZpeHR1cmU=
mvb_state=''
mvb_engine=("$QA_NODE" "$QA_ROOT/engine.mjs")
`;
  writeFileSync(join(root,'run.sh'),setup+publicInstallationSourceWorkers()+String.raw`
status=0
public_source_worker "$QA_OPERATION" || status=$?
printf '%s' "$status" > "$QA_ROOT/status"
if [[ -d "$installer_lock/backup-workers" ]];then
 if mvb_worker_journal_cleanup && mvb_worker_journal_close;then :;else printf retained > "$QA_ROOT/retained";fi
fi
`);
  const result=spawnSync('/bin/bash',[join(root,'run.sh')],{encoding:'utf8',timeout:20000,maxBuffer:8192,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,QA_ROOT:root,QA_NODE:process.execPath,QA_FAULT:fault,QA_OPERATION:operation}});
  assert.equal(result.status,0,result.stderr);assert.equal(result.stdout,'');assert.equal(result.stderr,'');
  const events=existsSync(join(root,'events'))?readFileSync(join(root,'events'),'utf8').trim().split('\n').map(JSON.parse):[];
  check({root,events,status:Number(readFileSync(join(root,'status'),'utf8')),
   retained:existsSync(join(root,'retained')),journal:existsSync(join(root,'lock/backup-workers'))});
 }finally {rmSync(root,{recursive:true,force:true});}
}

test('the rendered workers record intent before Docker and confine all three source operations',()=>{
 for(const operation of ['download','refresh','verify'])workspace(operation,'',({events,status,journal})=>{
  assert.equal(status,0);assert.equal(journal,false);
  assert.deepEqual(events.map(row=>row[0]),['run','remove']);
  assert.deepEqual(events[0],['run',operation,operation==='download'?'bridge':'none']);
 });
});
test('a lost source worker CID retains the journal even when the engine reports no object',()=>workspace('verify','lost-cid',f=>{
 assert.notEqual(f.status,0);assert.ok(f.retained&&f.journal);
 assert.ok(readdirSync(join(f.root,'lock/backup-workers')).some(name=>name.startsWith('task-')));
 assert.deepEqual(f.events.map(row=>row[0]),['run']);
}));
test('a timeout stops and removes only the acknowledged source worker before closing its journal',()=>workspace('verify','timeout',f=>{
 assert.equal(f.status,124);assert.equal(f.journal,false);
 assert.deepEqual(f.events.map(row=>row[0]),['run','stop','remove']);
}));
test('a substituted source worker owner is never removed and keeps its receipts',()=>workspace('verify','foreign-owner',f=>{
 assert.notEqual(f.status,0);assert.ok(f.retained&&f.journal);
 assert.deepEqual(f.events.map(row=>row[0]),['run']);
}));
test('malformed source worker receipts cannot turn an unsuccessful verification into success',()=>{
 for(const fault of ['bad-output','padded-count'])workspace('verify',fault,f=>{
  assert.notEqual(f.status,0);assert.equal(f.journal,false);
  assert.deepEqual(f.events.map(row=>row[0]),['run','remove']);
 });
});

test('an installer saved inside an existing checkout refreshes mismatched assets before any helper can run',()=>{
 const template=readFileSync(new URL('../install-private.sh',import.meta.url),'utf8');
 const begin=template.indexOf('if ! public_source_worker verify;then'),end=template.indexOf('\nrm -rf -- "$stage"',begin);
 assert.ok(begin>0&&end>begin);
 for(const fault of ['matching','outdated','download','incomplete','refresh','final-verify','already-refreshed']){
  const root=mkdtempSync(join(tmpdir(),'public-source-in-place-'));
  try{
   const program=[
    'set -euo pipefail','stage=$QA_ROOT/source','needs_source=0','if [[ "$QA_FAULT" == already-refreshed ]];then needs_source=2;fi',
    'fail(){ exit 1; }','count=0',
    'public_source_worker(){ printf "%s\\n" "$1" >> "$QA_ROOT/events";if [[ "$1" == verify ]];then ((++count));if (( count == 1 ));then [[ "$QA_FAULT" == matching ]];else [[ "$QA_FAULT" != final-verify ]];fi;else [[ "$QA_FAULT" != "$1" ]];fi; }',
    'complete_checkout(){ [[ "$1" == "$stage/source" && "$QA_FAULT" != incomplete ]]; }',
    template.slice(begin,end),'printf allowed >> "$QA_ROOT/allowed"','',
   ].join('\n');
   const result=spawnSync('/bin/bash',['-c',program],{encoding:'utf8',timeout:5000,maxBuffer:8192,
    env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,QA_ROOT:root,QA_FAULT:fault}});
   const accepted=['matching','outdated'].includes(fault);
   assert.equal(result.status===0,accepted,result.stderr);assert.equal(existsSync(join(root,'allowed')),accepted);
   const events=readFileSync(join(root,'events'),'utf8').trim().split('\n');
   assert.deepEqual(events,fault==='matching'||fault==='already-refreshed'?['verify']:
    ['download','incomplete'].includes(fault)?['verify','download']:
    fault==='refresh'?['verify','download','refresh']:['verify','download','refresh','verify']);
  }finally{rmSync(root,{recursive:true,force:true});}
 }
});
