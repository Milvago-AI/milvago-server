import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {qualificationVersion,verifyPublicRelease} from './check-public-installer.mjs';
import { publicInstallationSourceSeeds, publicInstallationSourceDescriptor } from './public-install-source.mjs';
import { serializeInstallationSourceManifest } from './install-source.mjs';
const sourceFiles=serializeInstallationSourceManifest({schema:1,kind:'milvago.installation-source',product:'milvago-server',sourceCommit:'a'.repeat(40),
 files:[...publicInstallationSourceSeeds].sort().map(path=>({path,bytes:1,sha256:'f'.repeat(64)}))}).toString('base64');
const source=()=>publicInstallationSourceDescriptor(sourceFiles,'a'.repeat(40));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function fixture(change={}){
 if(change.identity&&!Object.hasOwn(change,'source'))change={...change,source:source()};
 const metadata=Buffer.from(JSON.stringify({version:'1.1.0',source_commit:'a'.repeat(40),image:'ghcr.io/milvago-ai/milvago-server:1.1.0@sha256:'+'b'.repeat(64),...change}));
 const release=JSON.parse(metadata);
 const installer=Buffer.from("#!/usr/bin/env bash\nMILVAGO_RELEASE_VERSION='1.1.0'\nSOURCE_COMMIT='"+release.source_commit+"'\nIMAGE='"+release.image+"'\n"+
  (release.backup?"BACKUP_IMAGE='"+release.backup.image+"'\nBACKUP_NATIVE_DIGEST='"+release.backup.native_digest+"'\n":"")+
  (release.identity?"IDENTITY_IMAGE='"+release.identity.image+"'\n":"")+
  (release.source?"SOURCE_FILES='"+sourceFiles+"'\n":""));
 const sums=Buffer.from(sha(installer)+'  install-private.sh\n'+sha(metadata)+'  release.json\n');
 return {installer,metadata,sums};
}
test('qualification version has no shell or future-version interpretation',()=>{
 assert.equal(qualificationVersion('1.1.0'),'1.1.0');
 for(const version of [undefined,'1.1.0\n','1.1.0;id','$(id)','1.0.5','latest','1.2.0'])assert.throws(()=>qualificationVersion(version));
});
test('matching exact assets return only public release identity and hashes',()=>{
 const {installer,metadata,sums}=fixture();
 const release=verifyPublicRelease('1.1.0',installer,metadata,sums);
 assert.equal(release.version,'1.1.0');assert.equal(release.installer_sha256,sha(installer));
 assert.equal(release.metadata_sha256,sha(metadata));assert.equal(Object.keys(release).length,5);
});
for(const [name,change]of Object.entries({version:{version:'1.0.5'},source:{source_commit:'main'},image:{image:'ghcr.io/other/image:1.1.0@sha256:'+'b'.repeat(64)},extra:{unexpected:'private-value'}})){
 test('coherently checksummed invalid metadata refuses: '+name,()=>{
  const {installer,metadata,sums}=fixture(change);assert.throws(()=>verifyPublicRelease('1.1.0',installer,metadata,sums));
 });
}
test('mismatching installer binding refuses even with recomputed checksums',()=>{
 const {installer,metadata}=fixture();
 const modified=Buffer.from(installer.toString().replace('SOURCE_COMMIT=', 'UNBOUND_SOURCE_COMMIT='));
 const sums=Buffer.from(sha(modified)+'  install-private.sh\n'+sha(metadata)+'  release.json\n');
 assert.throws(()=>verifyPublicRelease('1.1.0',modified,metadata,sums));
});
test('changed bytes, duplicate entries, unexpected names and old pin mismatch refuse',()=>{
 const {installer,metadata,sums}=fixture();
 assert.throws(()=>verifyPublicRelease('1.1.0',Buffer.concat([installer,Buffer.from('x')]),metadata,sums));
 const row=sha(installer)+'  install-private.sh\n';
 for(const invalid of [row+row,sums.toString()+row,sums.toString().replace('release.json','../../release.json')])assert.throws(()=>verifyPublicRelease('1.1.0',installer,metadata,Buffer.from(invalid)));
 assert.throws(()=>verifyPublicRelease('1.0.5',installer,metadata,sums));
});

const backup=()=>({image:'ghcr.io/milvago-ai/milvago-server-backup:1.1.0@sha256:'+'c'.repeat(64),
 native_digest:'d'.repeat(64),source_commit:'a'.repeat(40)});
test('new assets bind the backup image, native digest and source while legacy assets remain valid',()=>{
 const current=fixture({backup:backup()});
 assert.deepEqual(verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums).backup,backup());
 const legacy=fixture();
 assert.equal(verifyPublicRelease('1.1.0',legacy.installer,legacy.metadata,legacy.sums).backup,undefined);
});
test('coherently checksummed backup drift refuses a different package, revision, native digest or shape',()=>{
 for(const value of [null,{},[],{...backup(),extra:true},{...backup(),source_commit:'e'.repeat(40)},
  {...backup(),native_digest:'latest'},{...backup(),image:backup().image.replace('/milvago-server-backup:', '/other:')}]){
  const current=fixture({backup:value});
  assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums));
 }
});
test('checksums alone cannot substitute or duplicate either installer backup constant',()=>{
 const current=fixture({backup:backup()});
 for(const modified of [current.installer.toString().replace('BACKUP_NATIVE_DIGEST=', 'UNBOUND_BACKUP_NATIVE_DIGEST='),
  current.installer.toString().replace(backup().native_digest,'e'.repeat(64)),
  current.installer.toString()+"BACKUP_IMAGE='"+backup().image+"'\n"]){
  const installer=Buffer.from(modified);
  const sums=Buffer.from(sha(installer)+'  install-private.sh\n'+sha(current.metadata)+'  release.json\n');
  assert.throws(()=>verifyPublicRelease('1.1.0',installer,current.metadata,sums));
 }
});
test('legacy metadata cannot silently discard backup constants present in an installer',()=>{
 const current=fixture({backup:backup()}),legacy=fixture();
 const sums=Buffer.from(sha(current.installer)+'  install-private.sh\n'+sha(legacy.metadata)+'  release.json\n');
 assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,legacy.metadata,sums));
});

const identity=()=>({image:'ghcr.io/milvago-ai/milvago-server-identity:1.1.0@sha256:'+'e'.repeat(64),source_commit:'a'.repeat(40)});
test('identity release binding survives checksum verification and cannot be omitted from new installers',()=>{
 const current=fixture({backup:backup(),identity:identity()});
 assert.deepEqual(verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums).identity,identity());
 const legacy=fixture({backup:backup()});
 const sums=Buffer.from(sha(current.installer)+'  install-private.sh\n'+sha(legacy.metadata)+'  release.json\n');
 assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,legacy.metadata,sums));
});
test('identity source, package, digest, duplicate constants and unexpected authority refuse',()=>{
 for(const value of [null,[],{}, {...identity(),source_commit:'f'.repeat(40)}, {...identity(),extra:true},
   {...identity(),image:identity().image.replace('/milvago-server-identity:', '/other:')},
   {...identity(),image:identity().image.replace('e'.repeat(64),'b'.repeat(64))},
   {...identity(),image:identity().image.replace('e'.repeat(64),'c'.repeat(64))}]){
  const current=fixture({backup:backup(),identity:value});
  assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums));
 }
 const current=fixture({backup:backup(),identity:identity()});
 for(const text of [current.installer.toString().replace('IDENTITY_IMAGE=','UNBOUND_IDENTITY_IMAGE='),
   current.installer.toString()+"IDENTITY_IMAGE='"+identity().image+"'\n"]){
  const changed=Buffer.from(text),sums=Buffer.from(sha(changed)+'  install-private.sh\n'+sha(current.metadata)+'  release.json\n');
  assert.throws(()=>verifyPublicRelease('1.1.0',changed,current.metadata,sums));
 }
});

test('source manifest descriptor refuses checksummed drift, omission and ambiguous constants',()=>{
 for(const value of [null,[],{}, {...source(),extra:true},{...source(),files:0},
  {...source(),files:source().files+1},{...source(),source_commit:'f'.repeat(40)},
  {...source(),manifest_sha256:'e'.repeat(64)}]) {
  const current=fixture({backup:backup(),identity:identity(),source:value});
  assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums));
 }
 const current=fixture({backup:backup(),identity:identity()});
 assert.deepEqual(verifyPublicRelease('1.1.0',current.installer,current.metadata,current.sums).source,source());
 for(const text of [current.installer.toString().replace('SOURCE_FILES=','UNBOUND_SOURCE_FILES='),
  current.installer.toString()+"SOURCE_FILES='"+sourceFiles+"'\n",
  current.installer.toString().replace(sourceFiles,'image/png')]) {
  const installer=Buffer.from(text),sums=Buffer.from(sha(installer)+'  install-private.sh\n'+sha(current.metadata)+'  release.json\n');
  assert.throws(()=>verifyPublicRelease('1.1.0',installer,current.metadata,sums));
 }
 const legacy=fixture();
 const sums=Buffer.from(sha(current.installer)+'  install-private.sh\n'+sha(legacy.metadata)+'  release.json\n');
 assert.throws(()=>verifyPublicRelease('1.1.0',current.installer,legacy.metadata,sums));
});
