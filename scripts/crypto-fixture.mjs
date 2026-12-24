// Synthetic keys only. Emit one public fixture on stdout, never private material.
import { generateKeyPairSync } from 'node:crypto';
import { policyPublisher, publicKeys, publish } from './signed-documents.mjs';
const generate = algorithm => generateKeyPairSync(algorithm).privateKey;
const pair = algorithm => ({ed: generate('ed25519'),pq: generate(algorithm)});
const durable = pair('slh-dsa-sha2-256s');
const publisher = pair('slh-dsa-sha2-256s');
const live = pair('ml-dsa-87');
const org = '11111111-1111-4111-8111-111111111111';
const device = '22222222-2222-4222-8222-222222222222';
const meta = {kind:'policy', edition:'community', organization:org, scope:'endpoint', revision:'21', keyset:'v3'};
const payload = Buffer.from(JSON.stringify({version:5,revision:21,capabilities:[],config:{
  collection:{}, services:[], dlp_legacy_disabled:true, dlp_fingerprint:'a'.repeat(64),
  dlp_context:{organization_id:org,device_id:device,group_id:'none'},
  dlp:{schema_version:1,domain:'endpoint',inspection:true,native_inspection:false,journal:true,detectors:[],rules:[]}
}}));
const issue = policyPublisher(durable,live);
const {document,proof,digest} = issue(meta,payload,device,null,1000);
const {proof:next} = issue(meta,payload,device,digest,1100);
const anchor = publish({...meta,kind:'anchor',organization:'publisher'}, Buffer.from('anchor-fixture'), publisher);
const encode = key => key.export({format:'der',type:'spki'}).toString('base64');
const publisherKeys = publicKeys(publisher);
const a = publicKeys(durable);
const b = publicKeys(live);
console.log(JSON.stringify([encode(a.ed),encode(a.pq),encode(b.ed),encode(b.pq),encode(publisherKeys.ed),encode(publisherKeys.pq),
  document.toString('base64'),proof.toString('base64'),anchor.toString('base64'),next.toString('base64')]));
