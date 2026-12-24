// Isolated workload for the envelope publisher. No HTTP, database or production keys.
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {policyPublisher, publicKeys, verifyPolicy} from './signed-documents.mjs';
const generate = algorithm => generateKeyPairSync(algorithm).privateKey;
const pair = algorithm => ({ed:generate('ed25519'),pq:generate(algorithm)});
const durable = pair('slh-dsa-sha2-256s');
const live = pair('ml-dsa-87');
const trusted = publicKeys(durable);
const current = publicKeys(live);
const issue = policyPublisher(durable,live);
const meta = {kind:'policy', edition:'community', organization:'example', scope:'standard', revision:'1', keyset:'v1'};
const payload = Buffer.from('{"version":5,"controls":[]}');
const start = performance.now();
const seed = issue(meta,payload,'initial',null,1000);
const first = performance.now();
let proofBytes = 0;
const devices = 10000;
for (let i=0; i<devices; i++) {
  const id = 'device-'+i;
  const response = issue(meta,payload,id,seed.digest,1100);
  assert.equal(response.document,null);
  assert.equal(response.digest,seed.digest);
  proofBytes += response.proof.length;
  if (i % 1000 === 0 || i === devices-1) {
    assert.deepEqual(verifyPolicy(meta,id,seed.document,response.proof,trusted,current,1101),payload);
  }
}
console.log(JSON.stringify({devices, initialDocumentBytes:seed.document.length,proofBytes,
  firstSignatureMs:Math.round(first-start),refreshBatchMs:Math.round(performance.now()-first),
  maxRssKiB:process.resourceUsage().maxRSS}));
