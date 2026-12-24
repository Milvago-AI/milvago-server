// Test vectors for the Go and Rust readers. Output contains only public
// evidence. All private signing keys are generated and used in this process.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {publicKeys, publisherCompanion, signPackage} from './signed-documents.mjs';

const edition = process.argv[2];
if (!['community','commercial'].includes(edition)) throw new Error('test edition required');
const generate = (type='ed25519') => generateKeyPairSync(type).privateKey;
const encode = key => key.export({format:'raw-public'}).toString('base64');
const json = value => Buffer.from(JSON.stringify(value));
const previous = generateKeyPairSync('ed25519');
const active = generateKeyPairSync('ed25519');
function publisher(keyset, revision) {
  const keys = {ed:generate(), pq:generate('slh-dsa-sha2-256s')};
  const pin = [keyset,revision, ...Object.values(publicKeys(keys)).map(encode)].join(':');
  return {keys,pin,keyset,revision};
}
const old = publisher('old','1');
const current = publisher('new','2');
function proof(who, kind, scope, data, extension={}) {
  const meta = {kind,scope,edition,keyset:who.keyset,revision:who.revision,...extension};
  const signed = ['anchor','release','runtime'].includes(kind) ? publisherCompanion(meta,data,who.keys) :
    signPackage(meta,data,who.keys);
  return signed.toString('base64');
}
function envelope(pair, body) {
  const bytes = json(body);
  return {payload:bytes.toString('base64'),signature:sign(null,bytes,pair.privateKey).toString('base64')};
}
const expires_at = new Date(Date.now()+3600_000).toISOString();
const anchor = envelope(previous,{next_public_key:encode(active.publicKey),expires_at});
const artifact = Buffer.from('synthetic-release');
const sha256 = createHash('sha256').update(artifact).digest('hex');
const manifest = {edition,platform:'linux',version:'1.2.3',protocol:2,format:'binary',
  size:artifact.length,sha256,expires_at,artifact:'/v2/update/artifact/'+sha256,rollback_from:[]};
const release = envelope(active,manifest);
const retired = envelope(previous,manifest);
const archive = Buffer.from('synthetic-archive');
const installer = json({version:manifest.version,artifact:'test.tar.gz',
  sha256:createHash('sha256').update(archive).digest('hex'),size:archive.length});
const ext = {id:'sample@example.test',version:manifest.version};
const target='aarch64-apple-darwin';
const runtimePayload=json({schema:2,kind:'macos-runtime-release',platform:'macos',edition,architectures:[target],
  release:manifest.version,expires_at,agent:{},agent_cdhashes:[],application:{},helpers:{},source_sha256:sha256,team_id:'SYNTHETIC1'});
const runtime={payload:runtimePayload.toString('base64'),signature:sign(null,
  Buffer.concat([Buffer.from('milvago.macos-runtime-release.v2\0'),runtimePayload]),active.privateKey).toString('base64')};
process.stdout.write(json({
  runtime, runtimeProof:proof(current,'runtime',target,runtime),
  edition, active:encode(active.publicKey), previous:encode(previous.publicKey), pin:current.pin,
  oldPin:old.pin, anchor, release, retired, installer:installer.toString('base64'),
  anchorProof:proof(current,'anchor','endpoint',anchor),
  releaseProof:proof(current,'release','linux',release),
  retiredProof:proof(current,'release','linux',retired),
  oldPublisherProof:proof(old,'release','linux',release),
  installerProof:proof(current,'installer','linux',installer),
  extensionProof:proof(current,'extension','firefox',artifact,ext),
  oldExtensionProof:proof(old,'extension','firefox',artifact,ext)
}));
