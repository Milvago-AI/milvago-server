import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';

test('API budget remains a Compose override when an existing database URL is preserved',()=>{
 const source=readFileSync('install-private.sh','utf8');
 const root=mkdtempSync(join(tmpdir(),'milvago-api-budget-'));
 const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
 try{
  mkdirSync(join(root,'.local/generated'),{recursive:true});
  const original='services:\n  application:\n    environment:\n      DATABASE_URL: postgresql://fixture@database/milvago?sslmode=verify-full&connect_timeout=3&pool_max_conns=4\n';
  writeFileSync(join(root,'compose.yaml'),original);
  const start=source.indexOf('override="$root/.local/generated/compose.private.yaml"');
  const end=source.indexOf('\nEOF\n',start);
  assert.ok(start>0&&end>start);
  for(const budget of ['', '2']){
   const result=spawnSync(bash,['-eu','-c',source.slice(start,end+5)],{encoding:'utf8',timeout:5000,maxBuffer:8192,
    env:{PATH:'/usr/local/bin:/usr/bin:/bin',root,public_origin:'https://console.example.test',host_ip:'127.0.0.1',
     IMAGE:'fixture-application',IDENTITY_IMAGE:'fixture-identity',UPDATE_PUBLIC_KEY:'fixture-public-key',CADDY_IMAGE:'fixture-proxy',MILVAGO_API_CONTROL_CONNECTIONS:budget}});
   assert.equal(result.status,0,result.stderr);
   const rendered=readFileSync(join(root,'.local/generated/compose.private.yaml'),'utf8');
   assert.equal(rendered.split('MILVAGO_API_CONTROL_CONNECTIONS: "${MILVAGO_API_CONTROL_CONNECTIONS:-8}"').length-1,1);
   assert.doesNotMatch(rendered,/^      DATABASE_URL:/m);
   assert.equal(readFileSync(join(root,'compose.yaml'),'utf8'),original);
  }
 }finally{rmSync(root,{recursive:true,force:true});}
});
