import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, sign} from 'node:crypto';
import {publish, publicKeys, openDocument, policyPublisher, verifyPolicy} from './signed-documents.mjs';

const key = type => generateKeyPairSync(type).privateKey;
const pair = type => ({ed:key('ed25519'), pq:key(type)});
const durable = pair('slh-dsa-sha2-256s');
const online = pair('ml-dsa-87');
const trusted = publicKeys(durable);
const live = publicKeys(online);
const meta = {kind:'policy', edition:'community', organization:'org-a', scope:'browser', revision:'21', keyset:'v3'};
const payload = Buffer.from('{"version":5,"controls":[]}');

test('offline publisher requires both signatures over the same context and bytes', () => {
  const release = {...meta, kind:'release', organization:'publisher', scope:'linux-arm64'};
  const envelope = publish(release, payload, durable);
  const read = (bytes, changes={}) => openDocument({...release,...changes}, bytes, trusted);
  assert.deepEqual(read(envelope), payload);
  for (const changes of [{kind:'anchor'}, {edition:'commercial'}, {revision:'22'}, {keyset:'v4'}, {scope:'macos'}])
    assert.throws(() => read(envelope, changes));
  const wire = JSON.parse(envelope);
  for (let i=0; i<3; i++) {
    const copy = [...wire];
    const raw = Buffer.from(copy[i], 'base64');
    raw[raw.length-1] ^= 1;
    copy[i] = raw.toString('base64');
    assert.throws(() => read(Buffer.from(JSON.stringify(copy))));
  }
  for(const other of [Buffer.alloc(131073), Buffer.from('[]'), Buffer.from([137,80,78,71]),
    Buffer.from(JSON.stringify([...wire,null])), Buffer.from(JSON.stringify(wire.slice(0,2))),
    Buffer.concat([envelope, Buffer.from('\n')])]) assert.throws(() => read(other));
  assert.throws(() => publish(release, payload, online));
  assert.throws(() => publish({...release,revision:'18446744073709551616'}, payload, durable));
  assert.throws(() => publish({...release,revision:21}, payload, durable));
  // A new classical signature alone cannot authorize a different release.
  const body = JSON.parse(Buffer.from(wire[0],'base64'));
  body[7] = Buffer.from('different').toString('base64');
  const bytes = Buffer.from(JSON.stringify(body));
  const replaced = [bytes.toString('base64'),sign(null, bytes, durable.ed).toString('base64'),wire[2]];
  assert.throws(() => read(Buffer.from(JSON.stringify(replaced))));
});

test('one durable signature per effective policy and per tenant, fresh proof per device', () => {
  const issue = policyPublisher(durable, online);
  const first = issue(meta,payload,'device-a',null,1000);
  const next = issue(meta,payload,'device-a',first.digest,1100);
  assert.equal(next.document, null);
  const verify = (doc,proof,device='device-a',time=1101,ctx=meta) =>
    verifyPolicy(ctx,device,doc,proof,trusted,live,time);
  assert.deepEqual(verify(first.document,next.proof),payload);
  assert.throws(() => verify(first.document,next.proof,'device-b'));
  assert.throws(() => verify(first.document,next.proof,'device-a',2000));
  assert.throws(() => verify(first.document,next.proof,'device-a',1039));
  assert.throws(() => verify(first.document,next.proof,'device-a',1101,{...meta,revision:'22'}));
  const other = issue({...meta,organization:'org-b'},payload,'device-b',first.digest,1100);
  assert.notEqual(first.digest,other.digest);
  assert.throws(() => verify(other.document,next.proof));
  const changed = issue(meta,Buffer.from('{"version":5,"controls":["one"]}'),'device-a',first.digest,1100);
  assert.notEqual(first.digest,changed.digest);
  assert.throws(() => verify(first.document,changed.proof));
  first.document.fill(0);
  assert.deepEqual(verify(issue(meta,payload,'device-a',null,1101).document,next.proof),payload);
});

import {publisherCompanion} from './signed-documents.mjs';
test('companion binds the legacy release signature and platform', () => {
  const descriptor = {kind:'release',edition:'community',scope:'linux',revision:'2',keyset:'p2'};
  const legacy = {payload:payload.toString('base64'),signature:sign(null,payload,key('ed25519')).toString('base64')};
  const doc = publisherCompanion(descriptor,legacy,durable);
  assert.deepEqual(JSON.parse(openDocument({...descriptor,organization:'publisher'},doc,trusted)),[legacy.payload,legacy.signature]);
  assert.throws(()=>publisherCompanion({...descriptor,scope:'../linux'},legacy,durable));
  assert.throws(()=>publisherCompanion({...descriptor,revision:'0'},legacy,durable));
});

import {signPackage} from './signed-documents.mjs';
test('package proofs distinguish installer and browser targets', () => {
  const descriptor = {kind:'extension',scope:'firefox',edition:'community',organization:'publisher',revision:'2',keyset:'p2',version:'1.2.3',id:'example@example.test'};
  const doc = signPackage(descriptor, payload, durable);
  const fields = JSON.parse(openDocument(descriptor,doc,trusted));
  assert.deepEqual(fields.slice(0,2),[descriptor.id,descriptor.version]);
  assert.throws(()=>openDocument({...descriptor,scope:'chromium'},doc,trusted));
  const setup = {...descriptor,kind:'installer',scope:'linux'};
  const proof = signPackage(setup,payload,durable);
  assert.equal(openDocument(setup,proof,trusted).length,48);
  assert.throws(()=>openDocument({...setup,scope:'windows'},proof,trusted));
});
