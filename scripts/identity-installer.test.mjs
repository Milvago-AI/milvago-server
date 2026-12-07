import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const template=readFileSync(new URL('../install-private.sh',import.meta.url),'utf8');
function run(program,variables={}){
 const root=mkdtempSync(join(tmpdir(),'identity-installer-adapter-'));
 try{
  mkdirSync(join(root,'scripts'));writeFileSync(join(root,'scripts/identity-install.sh'),'# public driver fixture\n');
  const log=join(root,'events');
  const result=spawnSync('/bin/bash',['-euo','pipefail','-c',program],{encoding:'utf8',timeout:5000,maxBuffer:8192,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,TMPDIR:root,QA_ROOT:root,QA_LOG:log,...variables}});
  let events=[];try{events=readFileSync(log,'utf8').trim().split('\n');}catch{}
  return {...result,events};
 }finally {rmSync(root,{recursive:true,force:true});}
}

test('public installer authenticates identity before pulling, admitting or generating private configuration',()=>{
 const begin=template.indexOf("printf 'Verifying the identity storage controller signature");
 const end=template.indexOf('\ntrusted_installer_file "$root/scripts/postgres-native-install.sh"',begin);
 assert.ok(begin>0&&end>begin&&end<template.indexOf("printf 'Generating local configuration"));
 const prefix=[
  'root=$QA_ROOT','auth_dir=$QA_ROOT/auth','installer_lock=$QA_ROOT/lock','docker_as_root=0','NODE_IMAGE=synthetic-node',
  'COSIGN_IMAGE=synthetic-cosign','IDENTITY_IMAGE=synthetic-identity','SOURCE_COMMIT=$(printf "a%.0s" {1..40})','MILVAGO_RELEASE_VERSION=1.2.3','DOCKER_CONFIG=$QA_ROOT/auth',
  'fail(){ exit 1; }','trusted_installer_file(){ [[ -f "$1" && ! -L "$1" ]]; }',
  'run_docker(){ printf "%s\\n" "$1" >> "$QA_LOG";if [[ "$1" == run && "$QA_FAULT" == signature ]];then return 1;fi;if [[ "$1" == pull && "$QA_FAULT" == pull ]];then return 1;fi; }',
  'source(){ [[ "$1" == "$root/scripts/identity-install.sh" ]] || return 1;printf "source\\n" >> "$QA_LOG"; }',
  'mvi_admit_image(){ printf "admit\\n" >> "$QA_LOG";[[ "$mvi_reference" == "$IDENTITY_IMAGE" && "$mvi_commit" == "$SOURCE_COMMIT" && "$mvi_receipts_parent" == "$installer_lock" && "$QA_FAULT" != admission ]]; }','',
 ].join('\n');
 for(const fault of ['','signature','pull','admission']){
  const result=run(prefix+template.slice(begin,end),{QA_FAULT:fault});
  assert.equal(result.status===0,fault==='');assert.equal(result.stderr,'');
  assert.deepEqual(result.events,fault==='signature'?['run']:fault==='pull'?['run','pull']:['run','pull','source','admit']);
 }
});

test('both identity controller proofs precede Keycloak and a failure prevents its start',()=>{
 const begin=template.indexOf('run_docker "${compose[@]}" up -d --no-build --wait --wait-timeout 180 database identity-database');
 const end=template.indexOf('\ndatabase_ready=0',begin);
 assert.ok(begin>0&&end>begin);
 const prefix=[
  'compose=(compose -f /fixture/compose.yaml)','fail(){ exit 1; }',
  'run_docker(){ printf "%s\\n" "${@: -1}" >> "$QA_LOG";[[ "$QA_FAULT" != database || "${@: -1}" != identity-database ]]; }',
  'mvi_run(){ [[ "${mvi_compose[*]}" == "-f /fixture/compose.yaml" ]] || return 1;printf "%s\\n" "$1" >> "$QA_LOG";[[ "$QA_FAULT" != "$1" ]]; }','',
 ].join('\n');
 for(const fault of ['','database','install','check']){
  const result=run(prefix+template.slice(begin,end),{QA_FAULT:fault});
  assert.equal(result.status===0,fault==='');assert.equal(result.stderr,'');
  assert.deepEqual(result.events,fault==='database'?['identity-database']:fault==='install'?['identity-database','install']:
   fault==='check'?['identity-database','install','check']:['identity-database','install','check','identity']);
 }
});
