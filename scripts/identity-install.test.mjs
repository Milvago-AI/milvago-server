import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, copyFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';

const reference='registry.example.invalid/milvago/identity:1.2.3@sha256:'+'d'.repeat(64);
const environment=['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt','HOME=/nonexistent','TMPDIR=/scratch'];
const engine=String.raw`
import assert from 'node:assert/strict';
import { readFileSync,writeFileSync,readdirSync,existsSync,unlinkSync,appendFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
const root=process.env.QA_ROOT,args=process.argv.slice(2),fault=process.env.QA_FAULT;
const nodeImage='sha256:'+'2'.repeat(64),identityImage='sha256:'+'e'.repeat(64),model=JSON.parse(readFileSync(root+'/model'));
const defaultEnv=JSON.parse(readFileSync(root+'/image-env')),reference=readFileSync(root+'/reference','utf8');
const event=value=>appendFileSync(root+'/events',JSON.stringify(value)+'\n'),path=cid=>root+'/objects/'+cid;
const load=cid=>JSON.parse(readFileSync(path(cid))),save=(cid,row)=>writeFileSync(path(cid),JSON.stringify(row));
const imageConfig={User:'65532:65532',WorkingDir:'/home/nonroot',Env:defaultEnv,
 Entrypoint:['/usr/local/bin/node','/usr/local/lib/milvago/identity-storage-controller.mjs'],Cmd:['check'],
 Labels:{'org.opencontainers.image.revision':'a'.repeat(40),'org.opencontainers.image.version':'1.2.3','io.milvago.identity.postgresql-version':'19.0-2.pgdg13+1'}};
const input=async()=>{let size=0;const chunks=[];for await(const part of process.stdin){size+=part.length;assert.ok(size<=1048576);chunks.push(part);}return Buffer.concat(chunks,size);};
const value=flag=>args[args.indexOf(flag)+1];
const owner=()=>value('--label').split('=')[1];
function checkIntent(nonce,image,network,user){
 const task=root+'/lock/backup-workers/task-'+nonce,body=readFileSync(task+'/intent','utf8');
 assert.ok(body.includes('name=mvb-'+nonce+'\nimage='+image+'\nnetwork='+network+'\nuser='+user+'\nowner='+nonce));
 assert.equal(value('--cidfile'),task+'/cid');assert.ok(!existsSync(task+'/cid'));
 for(const flag of ['--pull=never','--log-driver=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--cpus=1'])assert.ok(args.includes(flag));
 assert.ok(!args.some(arg=>arg.includes('docker.sock')||arg.includes('POSTGRES_PASSWORD')||arg.includes('b'.repeat(64))||arg.includes('c'.repeat(64))));
 return task;
}
try {
 if(args[0]==='image'){
  if(args.includes('--format'))process.stdout.write(nodeImage+'\n');
  else {assert.equal(args.at(-1),reference);process.stdout.write(JSON.stringify([{Id:identityImage,Os:'linux',Architecture:'amd64',Config:imageConfig}]));}
 }else if(args[0]==='compose'){assert.ok(args.includes('config'));process.stdout.write(JSON.stringify(model));}
 else if(args[0]==='volume'){
  const volume={Name:model.volumes['identity-state'].name,Driver:'local',Scope:'local',Options:null,
   Labels:{'com.docker.compose.project':model.name,'com.docker.compose.volume':fault==='bad-volume'?'foreign':'identity-state'}};
  assert.equal(args.at(-1),volume.Name);
  if(args[1]==='create')process.stdout.write(volume.Name+'\n');else if(args[1]==='inspect')process.stdout.write(JSON.stringify([volume]));else throw Error('volume operation');
 }else if(args[0]==='run'){
  const nonce=owner(),task=checkIntent(nonce,nodeImage,'none',value('--user')),cid=randomBytes(32).toString('hex');
  assert.ok(args.includes('--network=none'));assert.equal(value('--memory=256m'),'--memory-swap=256m');
  assert.ok(args.includes('type=bind,source='+root+'/source/scripts,target=/source/scripts,readonly'));
  writeFileSync(task+'/cid',cid,{mode:0o600,flag:'wx'});
  save(cid,{image:nodeImage,nonce,network:'none',user:value('--user'),name:'mvb-'+nonce,running:true});
  const start=args.lastIndexOf('-i')+1,end=args.indexOf('timeout'),variables=Object.fromEntries(args.slice(start,end).map(arg=>{const at=arg.indexOf('=');return [arg.slice(0,at),arg.slice(at+1)];}));
  const operation=args.at(-1);event(['admission',operation]);
  const result=spawnSync(process.execPath,[root+'/source/scripts/identity-install-input.mjs',operation],{input:await input(),encoding:null,timeout:10000,maxBuffer:1048577,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,...variables}});
  if(result.stdout)process.stdout.write(result.stdout);
  if(result.status===0)assert.equal(result.stderr.length,0);
  else assert.equal(result.stderr.toString(),'Public identity installation admission failed; keep traffic closed.\n');
  unlinkSync(path(cid));process.exitCode=result.status??1;
 }else if(args[0]==='create'){
  const nonce=owner(),task=checkIntent(nonce,identityImage,model.name+'_default','65532:65532'),cid=randomBytes(32).toString('hex'),mode=args.at(-1),service=mode==='install'?'identity-storage-install':'identity-storage';
  assert.equal(args.at(-2),identityImage);assert.equal(value('--name'),'mvb-'+nonce);
  for(const flag of ['--user=65532:65532','--memory=256m','--memory-swap=256m','--pids-limit=64','-i'])assert.ok(args.includes(flag));
  const labels=Object.fromEntries(args.filter((_,i)=>args[i-1]==='--label').map(arg=>{const at=arg.indexOf('=');return [arg.slice(0,at),arg.slice(at+1)];}));
  const row={Id:cid,Image:identityImage,Name:'/mvb-'+nonce,
   Config:{...imageConfig,Labels:labels,Cmd:[mode],OpenStdin:true,StdinOnce:false,Tty:false,Env:[...defaultEnv,...args.filter((_,i)=>args[i-1]==='-e')]},
   HostConfig:{Privileged:false,ReadonlyRootfs:true,CapDrop:['ALL'],CapAdd:null,SecurityOpt:['no-new-privileges'],
    LogConfig:{Type:'none'},RestartPolicy:{Name:'no',MaximumRetryCount:0},NetworkMode:model.name+'_default',NanoCpus:1000000000,
    Memory:268435456,MemorySwap:268435456,PidsLimit:64,AutoRemove:false,PublishAllPorts:false,PortBindings:{},Binds:null,
    Mounts:[{Type:'volume',Source:model.volumes['identity-state'].name,Target:'/state'}],Devices:[],DeviceRequests:null,VolumesFrom:null,
    PidMode:'',IpcMode:'private',UTSMode:'',CgroupnsMode:'private',ExtraHosts:null,
    Tmpfs:{'/scratch':'rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700'},
    Ulimits:[{Name:'core',Soft:0,Hard:0},{Name:'fsize',Soft:1048576,Hard:1048576}]},
   Mounts:[{Type:'volume',Name:model.volumes['identity-state'].name,Destination:'/state',RW:true}],
   State:{Running:false,Pid:0,Restarting:false,Dead:false,OOMKilled:false,Paused:false,Error:'',Status:'created',ExitCode:0},
   NetworkSettings:{Networks:{[model.name+'_default']:{}},Ports:{}}};
  save(cid,{image:identityImage,nonce,network:model.name+'_default',user:'65532:65532',name:'mvb-'+nonce,running:false,row});event(['create',mode]);
  if(fault==='lost-cid')process.exit(125);
  writeFileSync(task+'/cid',cid,{mode:0o600,flag:'wx'});process.stdout.write(cid+'\n');
 }else if(args[0]==='ps'){
  const filter=args.at(-1);for(const cid of readdirSync(root+'/objects'))if(filter==='id='+cid)process.stdout.write(cid+'\n');
 }else if(args[0]==='inspect'){
  const cid=args.at(-1),object=load(cid);
  if(args.includes('--format'))process.stdout.write([cid,object.image,object.nonce,object.network,'none',object.user,'/'+object.name,String(object.running),object.running?'42':'0'].join('|'));
  else process.stdout.write(JSON.stringify([object.row]));
 }else if(args[0]==='start'){
  const cid=args.at(-1),object=load(cid);assert.ok(object.row);assert.deepEqual(args.slice(0,-1),['start','-ai']);
  assert.equal(readFileSync(root+'/lock/backup-workers/task-'+object.nonce+'/cid','utf8'),cid);
  event(['start',object.row.Config.Cmd[0]]);object.running=true;object.row.State.Running=true;object.row.State.Status='running';object.row.State.Pid=42;save(cid,object);
  const bytes=await new Promise((resolve,reject)=>{const chunks=[];let size=0;process.stdin.on('data',part=>{size+=part.length;if(size>4096)reject(Error('too large'));chunks.push(part);if(part.includes(10))resolve(Buffer.concat(chunks,size));});process.stdin.on('end',()=>reject(Error('EOF before input')));});
  const privateInput=JSON.parse(bytes);assert.equal(privateInput.instance,'a'.repeat(64));
  assert.equal(new URL(privateInput.source_url).password,'b'.repeat(64));assert.equal(new URL(privateInput.target_url).password,'c'.repeat(64));event(['private-input']);
  if(fault!=='early-return'){
   object.running=false;Object.assign(object.row.State,{Running:false,Status:'exited',Pid:0,ExitCode:fault==='terminal-failure'?7:0});save(cid,object);
  }
  process.stdout.write('{"identity_storage":"ready"}\n'+(fault==='extra-output'?'unexpected\n':fault==='nul-output'?String.fromCharCode(0):''));
  process.stdin.destroy();
 }else if(args[0]==='stop'){
  const cid=args.at(-1),object=load(cid);event(['stop']);object.running=false;if(object.row)Object.assign(object.row.State,{Running:false,Pid:0,Status:'exited'});save(cid,object);
 }else if(args[0]==='rm'){event(['remove']);unlinkSync(path(args.at(-1)));}
 else throw Error('unexpected operation');
}catch {process.exitCode=1;}
`;

function workspace(mode,fault,shared,check) {
 const root=mkdtempSync(join(tmpdir(),'identity-public-driver-'));
 try {
  for(const name of ['lock','objects','source','source/scripts'])mkdirSync(join(root,name),{mode:0o700});
  for(const name of readdirSync(new URL('.',import.meta.url)))if(/\.(mjs|sh)$/.test(name))copyFileSync(new URL(name,import.meta.url),join(root,'source/scripts',name));
  const model=independentIdentityModel();model.networks={default:{name:model.name+'_default'}};
  for(const name of ['database','identity-database','identity-storage','identity-storage-install'])model.services[name].networks={default:{}};
  for(const name of ['identity-storage','identity-storage-install'])Object.assign(model.services[name],{image:reference,memswap_limit:268435456});
  writeFileSync(join(root,'model'),JSON.stringify(model));writeFileSync(join(root,'image-env'),JSON.stringify(environment));writeFileSync(join(root,'reference'),reference);
  writeFileSync(join(root,'engine.mjs'),engine);
  const program=[
   'set -euo pipefail','umask 077','source "$QA_ROOT/source/scripts/backup-install.sh"','source "$QA_ROOT/source/scripts/backup-install-workers.sh"','source "$QA_ROOT/source/scripts/identity-install.sh"',
   'mvb_engine=("$QA_NODE" "$QA_ROOT/engine.mjs")','mvb_state=','mvi_source="$QA_ROOT/source"','mvi_receipts_parent="$QA_ROOT/lock"',
   'mvi_node_image=sha256:$(printf "2%.0s" {1..64})','mvi_reference=$(cat "$QA_ROOT/reference")','mvi_version=1.2.3','mvi_commit=$(printf "a%.0s" {1..40})','mvi_compose=(-f /fixture/compose.yaml)',
   ...(shared?['mvb_worker_journal_open "$mvi_receipts_parent"']:[]),
   'status=0','mvi_admit_image || status=1','if [[ "$status" == 0 ]];then mvi_run "$QA_MODE" || status=1;fi','printf "%s" "$status" > "$QA_ROOT/status"',
   ...(shared?['[[ -f "$mvi_receipts_parent/backup-workers/owner" ]] || exit 3']:[]),
   'if [[ -d "$mvi_receipts_parent/backup-workers" ]];then',' if mvb_worker_journal_cleanup && mvb_worker_journal_close;then :;else printf retained > "$QA_ROOT/retained";fi','fi','',
  ].join('\n');
  writeFileSync(join(root,'run.sh'),program);
  const result=spawnSync('/bin/bash',[join(root,'run.sh')],{encoding:'utf8',timeout:35000,maxBuffer:8192,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,QA_ROOT:root,QA_NODE:process.execPath,QA_MODE:mode,QA_FAULT:fault}});
  assert.equal(result.status,0,result.stderr);assert.equal(result.stdout,'');assert.equal(result.stderr,'');
  const events=existsSync(join(root,'events'))?readFileSync(join(root,'events'),'utf8').trim().split('\n').map(JSON.parse):[];
  check({events,status:Number(readFileSync(join(root,'status'),'utf8')),remaining:readdirSync(join(root,'objects')).length,
   retained:existsSync(join(root,'retained')),journal:existsSync(join(root,'lock/backup-workers'))});
 }finally {rmSync(root,{recursive:true,force:true});}
}

test('host identity install and check bind actual admission, CID and private input before accepting completion',()=>{
 for(const mode of ['install','check'])workspace(mode,'',false,f=>{
  assert.equal(f.status,0);assert.equal(f.remaining,0);assert.equal(f.journal,false);
  assert.deepEqual(f.events.filter(row=>row[0]==='admission').map(row=>row[1]),['image','plan','created','input','completed']);
  assert.ok(f.events.findIndex(row=>row[0]==='create')<f.events.findIndex(row=>row[0]==='private-input'));
 });
});
test('identity driver shares an active backup journal without closing its owner',()=>workspace('check','',true,f=>{
 assert.equal(f.status,0);assert.equal(f.remaining,0);assert.equal(f.journal,false);
}));
test('missing identity CID preserves uncertainty and never sends a private frame',()=>workspace('install','lost-cid',false,f=>{
 assert.notEqual(f.status,0);assert.ok(f.retained&&f.journal);assert.equal(f.remaining,1);
 assert.ok(!f.events.some(row=>['start','private-input'].includes(row[0])));
}));
test('foreign identity state volume labels refuse before the controller receives credentials',()=>workspace('install','bad-volume',false,f=>{
 assert.notEqual(f.status,0);assert.equal(f.remaining,0);assert.equal(f.journal,false);
 assert.ok(!f.events.some(row=>['start','private-input'].includes(row[0])));
}));
test('a ready frame cannot hide extra output, a live controller or a nonzero terminal exit',()=>{
 for(const fault of ['extra-output','nul-output','early-return','terminal-failure'])workspace('check',fault,false,f=>{
  assert.notEqual(f.status,0);assert.equal(f.remaining,0);assert.equal(f.journal,false);
  assert.equal(f.events.filter(row=>row[0]==='private-input').length,1);
 });
});
