import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,symlinkSync,rmSync,copyFileSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,dirname,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {collectPublicInstallationSource,decodePublicInstallationSource,publicInstallationSourceProgram,verifyPublicInstallationSource} from './public-install-source.mjs';
import {spawnSync} from 'node:child_process';
import vm from 'node:vm';
const source=readFileSync('install-private.sh','utf8');
const begin=source.indexOf('inspect_docker_cli() {');
const end=source.indexOf('valid_public_origin() {',begin);
const planStart=source.indexOf('install_compose=0');
const planEnd=source.indexOf('if (( install_engine || install_compose )); then',planStart);
// Checked inside a test case so a missing marker fails this file by name.
test('installer markers exist and the Docker check precedes prerequisites',()=>{
 assert.ok(begin>0 && end>begin);
 const inspect=source.indexOf('\ninspect_docker_cli\n');
 const prerequisites=source.indexOf('\n  ensure_prerequisites\n');
 assert.ok(inspect>0 && prerequisites>inspect);
 assert.ok(planEnd>planStart);
});
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
function run(path,version=0,compose=0){
 const log=join(mkdtempSync(join(tmpdir(),'milvago-cli-test-')),'calls');
 const r=spawnSync(bash,['-c',`set -euo pipefail
fail(){ printf '%s' "$*" >&2; exit 1; }
command(){
  if [[ "$1" == -v && "$2" == docker ]]; then
    [[ -n "$TEST_DOCKER_PATH" ]] || return 1
    printf '%s' "$TEST_DOCKER_PATH"
  else builtin command "$@"; fi
}
docker(){
  printf '%s\\n' "$*" >> "$TEST_LOG"
  if [[ "$1" == --version ]]; then return "$TEST_VERSION_STATUS"; fi
  return "$TEST_COMPOSE_STATUS"
}
compose_supports_reset(){ return 0; }
${source.slice(begin,end)}
printf 'prerequisites\\n' >> "$TEST_LOG"
${source.slice(planStart,planEnd)}
printf 'engine=%s compose=%s' "$install_engine" "$install_compose"
`],{env:{...process.env,TEST_DOCKER_PATH:path,TEST_VERSION_STATUS:String(version),TEST_COMPOSE_STATUS:String(compose),TEST_LOG:log},encoding:'utf8'});
 let calls='';try{calls=readFileSync(log,'utf8');}catch{}
 return {...r,calls};
}
test('Windows interop shim fails before any prerequisite or Compose call',()=>{
 const r=run('/mnt/c/Program Files/Docker/docker',1,1);
 assert.notEqual(r.status,0);assert.equal(r.calls,'');
 assert.ok(r.stderr.includes('WSL integration'));assert.ok(r.stderr.includes('Resources'));
});
test('broken native CLI fails before prerequisite or Compose call',()=>{
 const r=run('/usr/bin/docker',1,1);assert.notEqual(r.status,0);
 assert.equal(r.calls.trim(),'--version');assert.ok(r.stderr.includes('present but does not run'));
});
test('missing CLI permits installing the engine and Compose',()=>{
 const r=run('');assert.equal(r.status,0,r.stderr);assert.equal(r.stdout,'engine=1 compose=1');
 assert.equal(r.calls.trim(),'prerequisites');
});
for(const path of ['/usr/bin/docker','/usr/local/bin/docker']){
 test('working Linux CLI is preserved: '+path,()=>{
  const r=run(path);assert.equal(r.status,0,r.stderr);assert.equal(r.stdout,'engine=0 compose=0');
 });
}
test('working CLI without Compose retains the Compose installation path',()=>{
 const r=run('/usr/bin/docker',0,1);assert.equal(r.status,0,r.stderr);assert.equal(r.stdout,'engine=0 compose=1');
});

function sourceUpgrade(check){
 const fixture=mkdtempSync(join(tmpdir(),'milvago-pinned-upgrade-'));
 try{
  const root=join(fixture,'installation'),stage=join(fixture,'release'),incoming=join(stage,'source');
  for(const name of [root,stage,incoming])mkdirSync(name,{mode:0o700});
  const sourceRoot=resolve(fileURLToPath(new URL('..',import.meta.url))),revision='a'.repeat(40);
  const encoded=collectPublicInstallationSource(sourceRoot,revision),manifest=decodePublicInstallationSource(encoded,revision);
  for(const file of manifest.files){const target=join(incoming,file.path);mkdirSync(dirname(target),{recursive:true,mode:0o755});copyFileSync(join(sourceRoot,file.path),target);chmodSync(target,0o644);}
  const preserved=new Map([['compose.yaml','operator Compose'],['deploy/postgres-init.sh','operator bootstrap'],['.env','existing private secrets'],['.local/generated/realm.json','existing private realm']]);
  for(const [name,bytes] of preserved){mkdirSync(dirname(join(root,name)),{recursive:true,mode:0o755});writeFileSync(join(root,name),bytes,{mode:0o600});}
  mkdirSync(join(root,'scripts'),{mode:0o755});writeFileSync(join(root,'scripts/local-init.mjs'),'older initializer');writeFileSync(join(root,'cosign.pub'),'older managed public key');
  const program=join(fixture,'verifier.mjs');writeFileSync(program,publicInstallationSourceProgram());
  const functions=source.slice(source.indexOf('trusted_install_parent() {'),source.indexOf('acquire_installer_lock() {'))
   +source.slice(source.indexOf('trusted_installer_file() {'),source.indexOf('release_installer_lock() {'))
   +source.slice(source.indexOf('base_checkout() {'),source.indexOf("script_root=''"));
  const plan=source.slice(source.indexOf('needs_source=0'),source.indexOf('install_compose=0'));
  const begin=source.indexOf('  if (( needs_source == 2 ));then'),end=source.indexOf('\n  else\n    mv -- "$stage/source" "$root"',begin);
  assert.ok(begin>0&&end>begin);
  const script=['set -euo pipefail','fail(){ exit 1; }',functions,
   'public_source_worker(){ "$QA_NODE" "$QA_PROGRAM" refresh "$SOURCE_COMMIT" "$SOURCE_FILES" "$stage/source" "$root" >/dev/null; }',
   plan,'[[ "$needs_source" == 2 ]]',source.slice(begin,end),'fi','complete_checkout "$root"',''].join('\n');
  const run=()=>spawnSync(bash,['-c',script],{encoding:'utf8',timeout:10000,maxBuffer:8192,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:fixture,TMPDIR:fixture,QA_NODE:process.execPath,QA_PROGRAM:program,root,stage,script_root:'',SOURCE_COMMIT:revision,SOURCE_FILES:encoded}});
  check({root,incoming,fixture,preserved,manifest,encoded,revision,run});
 }finally{rmSync(fixture,{recursive:true,force:true});}
}

test('an older installation refreshes pinned helpers and its public key while preserving operator files',()=>sourceUpgrade(f=>{
 for(let attempt=0;attempt<2;attempt++){
  const result=f.run();assert.equal(result.status,0,result.stderr);assert.equal(result.stdout,'');
  for(const [name,bytes] of f.preserved)assert.equal(readFileSync(join(f.root,name),'utf8'),bytes);
  for(const file of f.manifest.files)if(!f.preserved.has(file.path))assert.ok(readFileSync(join(f.root,file.path)).equals(readFileSync(join(f.incoming,file.path))),file.path);
  assert.equal(verifyPublicInstallationSource(f.root,f.encoded,f.revision).files,f.manifest.files.length);
 }
}));

test('the installer refresh path refuses a symlink destination before overwriting its target',()=>sourceUpgrade(f=>{
 const sentinel=join(f.fixture,'sentinel');writeFileSync(sentinel,'preserve');
 symlinkSync(sentinel,join(f.root,'scripts/projection-credentials.mjs'));
 const result=f.run();assert.notEqual(result.status,0);assert.equal(readFileSync(sentinel,'utf8'),'preserve');
 assert.equal(readFileSync(join(f.root,'.env'),'utf8'),'existing private secrets');
}));

test('a managed backup cannot silently lose its archive configuration through the current production installer',()=>{
 const root=mkdtempSync(join(tmpdir(),'milvago-managed-backup-upgrade-'));
 try{
  const start=source.indexOf('refuse_unhandled_backups() {'),end=source.indexOf("script_root=''",start);
  assert.ok(start>0&&end>start);
  const call=source.indexOf('\nrefuse_unhandled_backups "$root"\n');
  assert.ok(call>start&&call<source.indexOf('\nneeds_source=0\n'));
  const execute=()=>spawnSync(bash,['-eu','-c','fail(){ printf \'%s\\n\' "$1" >&2; exit 1; }\n'+source.slice(start,end)+'\nrefuse_unhandled_backups "$root"\nprintf continued'],
   {encoding:'utf8',env:{PATH:process.env.PATH,root}});
  assert.equal(execute().stdout,'continued');
  const directory=join(root,'.local/generated');mkdirSync(directory,{recursive:true});
  for(const name of ['backup-deployment.json','backup-initialized.json']){
   const path=join(directory,name);writeFileSync(path,'{}');
   const result=execute();assert.notEqual(result.status,0);assert.equal(result.stdout,'');
   assert.ok(result.stderr.includes('This instance has managed backups.'));
   rmSync(path);
  }
  const path=join(directory,'backup-initialized.json');symlinkSync(join(root,'missing-file'),path);
  assert.notEqual(execute().status,0);
 }finally{rmSync(root,{recursive:true,force:true});}
});

test('gateway readiness allows a resumable storage migration and still has a deadline',async()=>{
 const marker=source.indexOf("printf 'Waiting for Community readiness;");
 const begin=source.indexOf('(async () => {',marker);
 const end=source.indexOf('})().catch',begin);
 assert.ok(marker>0 && begin>marker && end>begin);
 const expression=source.slice(begin,end)+'})()';
 const run=async(readyAt)=>{
  let elapsed=0,calls=0;
  const context={
   performance:{now:()=>elapsed},
   process:{env:{MILVAGO_APP_URL:'http://127.0.0.1:4020'}},
   AbortSignal:{timeout:()=>undefined},
   fetch:async(url)=>{assert.equal(url,'http://127.0.0.1:4020/readyz');calls++;elapsed+=2000;return {status:elapsed>=readyAt?200:503};},
   setTimeout:(callback,delay)=>{elapsed+=delay;callback();},
  };
  let error;
  try{await vm.runInNewContext(expression,context,{timeout:1000});}catch(caught){error=caught;}
  return {elapsed,calls,error};
 };
 const migrated=await run(125000);
 assert.equal(migrated.error,undefined);
 assert.ok(migrated.elapsed>=125000);
 const expired=await run(Infinity);
 assert.match(expired.error?.message??'',/did not become ready/);
 assert.ok(expired.elapsed>=31*60*1000 && expired.elapsed<31*60*1000+3000);
 assert.ok(expired.calls<=621);
});
