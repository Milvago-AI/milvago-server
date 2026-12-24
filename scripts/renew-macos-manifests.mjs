// Run only on the offline release signer. Never copy the spool or keys to the server.
import {createHash, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';
import * as fs from 'node:fs';
import {basename, join} from 'node:path';
import {openDocument, publisherCompanion, signPackage} from './signed-documents.mjs';

const edition = 'community';
const day = 86400000;
const json = value => Buffer.from(JSON.stringify(value));
const hash = (bytes, algorithm = 'sha384') => createHash(algorithm).update(bytes).digest();
const utc = ms => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const proofName = name => name.replace(/\.json$/, '.v2.json');
const prefix = edition + '-macos-';
const current = prefix + 'current-source.json';
const targets = ['aarch64-apple-darwin','x86_64-apple-darwin'];

class Rejected extends Error {}
function check(ok, reason = 'invalid manifest set') {
  if (!ok) throw new Rejected(reason);
}
function directory(path) {
  const stat = fs.lstatSync(path);
  check(stat.isDirectory() && stat.uid === process.getuid() && !(stat.mode & 0o077), 'unsafe spool directory');
}
function read(path, max, privateFile = false) {
  const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    check(stat.isFile() && stat.uid === process.getuid() && stat.nlink === 1 &&
      !(stat.mode & (privateFile ? 0o077 : 0o022)) && stat.size > 0 && stat.size <= max, 'unsafe spool file');
    const data = Buffer.alloc(stat.size);
    for (let offset = 0; offset < data.length;) {
      const n = fs.readSync(fd, data, offset, data.length - offset, null);
      check(n > 0);
      offset += n;
    }
    check(fs.fstatSync(fd).size === stat.size);
    return data;
  } finally { fs.closeSync(fd); }
}
function line(path) {
  const bytes = read(path, 128, true);
  const text = bytes.toString('utf8');
  check(Buffer.from(text).equals(bytes));
  return text.replace(/\n$/, '');
}
function decode(value, length) {
  check(typeof value === 'string');
  const bytes = Buffer.from(value,'base64');
  check(bytes.toString('base64') === value && bytes.length === length);
  return bytes;
}
function publicKey(value, type = 'ed25519') {
  const key = decode(value, type === 'ed25519' ? 32 : 64);
  check(key.some(Boolean));
  return createPublicKey({format:'raw-public', asymmetricKeyType:type, key});
}
function signingKey(fd, expected) {
  const bytes = Buffer.alloc(16385);
  try {
    let count = 0;
    while (count < bytes.length) {
      const n = fs.readSync(fd, bytes, count, bytes.length - count, null);
      if (!n) break;
      count += n;
    }
    check(count && count < bytes.length);
    const key = createPrivateKey({key:bytes.subarray(0,count), format:'der', type:'pkcs8'});
    check(createPublicKey(key).equals(expected), 'signing key mismatch');
    return key;
  } finally { bytes.fill(0); }
}

function configuration([action, root, version, mode, ...extra]) {
  check(!extra.length && ['renew','status'].includes(action) && root &&
    typeof version === 'string' && /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2}$/.test(version) &&
    version.split('.').every(n => Number(n) <= 65535) && ['classic','hybrid'].includes(mode),
    'usage: status|renew ABSOLUTE_SPOOL VERSION classic|hybrid');
  check(root === fs.realpathSync(root), 'use the canonical spool path');
  directory(root);
  const {MILVAGO_UPDATE_PUBLIC_KEY:update, MILVAGO_PUBLISHER_V2:pin} = process.env;
  const config = {root, version, action, mode, update, pin, legacy:publicKey(update)};
  if (mode === 'hybrid') {
    check(pin && pin.length < 512 && pin.split(':').length === 4, 'publisher pin required');
    const [keyset, revision, ed, pq] = pin.split(':');
    check(revision !== '0' && ed !== update);
    config.publisher = {ed:publicKey(ed), pq:publicKey(pq,'slh-dsa-sha2-256s')};
    config.meta = {keyset, revision};
  } else check(pin === undefined, 'publisher pin requires hybrid mode');
  return config;
}

function exact(doc, fields) {
  check(doc !== null && typeof doc === 'object' && !Array.isArray(doc));
  check(Object.keys(doc).length === fields.length && fields.every(field => Object.hasOwn(doc,field)));
}
function checkRuntime(runtime) {
  exact(runtime.helpers,['flow','review','verifier']);
  exact(runtime.application,['app','safari']);
  const hashes = runtime.agent_cdhashes;
  check(Array.isArray(hashes) && hashes.length === 2 && hashes[0] !== hashes[1] &&
    hashes.every(h => typeof h === 'string' && /^[a-f0-9]{40}$/.test(h)));
  for (const role of [runtime.agent,runtime.application.app,runtime.application.safari,
    runtime.helpers.flow,runtime.helpers.review,runtime.helpers.verifier]) {
    exact(role,['bytes','cdhashes','sha256']);
    check(Number.isSafeInteger(role.bytes) && role.bytes > 0 && role.bytes <= 128 << 20 &&
      typeof role.sha256 === 'string' && /^[a-f0-9]{64}$/.test(role.sha256) &&
      Array.isArray(role.cdhashes) && role.cdhashes.length > 0 &&
      role.cdhashes.every(h => typeof h === 'string' && /^[a-f0-9]{40}$/.test(h)));
  }
  check(runtime.agent.cdhashes.length === 1 && hashes.includes(runtime.agent.cdhashes[0]));
}
function parse(bytes, newline = false) {
  const doc = JSON.parse(bytes);
  const encoded = json(doc);
  check(encoded.equals(bytes) || (newline && Buffer.concat([encoded,Buffer.from('\n')]).equals(bytes)));
  return doc;
}

function inspect(config, path) {
  directory(path);
  const {version, publisher, legacy} = config;
  const expected = new Set();
  function take(name, limit = 16384) {
    expected.add(name);
    return read(join(path,name),limit);
  }
  const docs = [];
  function open(name, kind, scope, domain) {
    const bytes = take(name);
    const envelope = parse(bytes,true);
    exact(envelope,['payload','signature']);
    check(typeof envelope.payload === 'string');
    const payload = Buffer.from(envelope.payload,'base64');
    check(payload.length > 0 && payload.length <= 8192 && payload.toString('base64') === envelope.payload);
    const message = Buffer.concat([Buffer.from(domain),payload]);
    check(verify(null,message,legacy,decode(envelope.signature,64)), 'invalid update signature');
    const meta = {kind,scope,edition,...config.meta};
    const files = new Map([[name,bytes]]);
    if (kind === 'installer') check(take(current).equals(bytes),'current source differs');
    if (kind === 'installer') files.set(current,bytes);
    if (publisher) {
      const binding = kind === 'installer' ? hash(bytes) : json([envelope.payload,envelope.signature]);
      for (const id of kind === 'installer' ? [name,current] : [name]) {
        const proof = take(proofName(id),128 << 10);
        check(openDocument({...meta,organization:'publisher'},proof,publisher).equals(binding),'publisher mismatch');
        files.set(proofName(id),proof);
      }
    }
    const doc = parse(payload);
    check(doc.edition === edition && doc.platform === 'macos');
    const expires = Date.parse(doc.expires_at);
    check(Number.isFinite(expires) && utc(expires) === doc.expires_at && expires > Date.now(),
      'expired or invalid manifest deadline');
    docs.push({name,domain,meta,doc,expires,files});
    return doc;
  }
  const source = open(prefix + version + '-source.json','installer','macos','milvago.macos-installer-source.v1\0');
  exact(source,['schema','kind','edition','platform','version','format','artifact','sha256','size','expires_at']);
  check(source.schema === 1 && source.kind === 'macos-installer-source' && source.version === version &&
    source.format === 'pkg' && source.artifact === 'milvago-' + edition + '-' + version + '-macos.pkg');
  const pkg = take(source.artifact,128 << 20);
  check(pkg.length === source.size && pkg.subarray(0,4).equals(Buffer.from('xar!')) &&
    hash(pkg,'sha256').toString('hex') === source.sha256, 'package mismatch');
  const release = open(prefix + 'update.json','release','macos','');
  const fields = ['format','version','edition','platform','protocol','sha256','size','expires_at','artifact'];
  if (Object.hasOwn(release,'rollback_from')) {
    check(Array.isArray(release.rollback_from) && !release.rollback_from.length, 'rollback requires manual approval');
    fields.push('rollback_from');
  }
  exact(release,fields);
  check(release.version === version && release.format === 'pkg' && release.protocol === 2 &&
    release.sha256 === source.sha256 && release.size === source.size &&
    release.artifact === '/v2/update/artifact/' + source.sha256);
  const runtimes = targets.map(target => {
    const runtime = open(prefix + version + '-runtime-' + target + '.json','runtime',target,
      'milvago.macos-runtime-release.v2\0');
    exact(runtime,['agent','agent_cdhashes','application','architectures','edition','expires_at','helpers',
      'kind','platform','release','schema','source_sha256','team_id']);
    check(runtime.kind === 'macos-runtime-release' && runtime.schema === 2 && runtime.release === version &&
      Array.isArray(runtime.architectures) && runtime.architectures.length === 1 && runtime.architectures[0] === target &&
      typeof runtime.team_id === 'string' && /^[A-Z0-9]{10}$/.test(runtime.team_id) &&
      typeof runtime.source_sha256 === 'string' && /^[a-f0-9]{64}$/.test(runtime.source_sha256));
    checkRuntime(runtime);
    return runtime;
  });
  check(runtimes[0].team_id === runtimes[1].team_id && runtimes[0].source_sha256 === runtimes[1].source_sha256);
  check(json(runtimes[0].agent_cdhashes).equals(json(runtimes[1].agent_cdhashes)) &&
    runtimes[0].agent.cdhashes[0] !== runtimes[1].agent.cdhashes[0]);
  check(fs.readdirSync(path).every(name => expected.has(name)), 'unexpected generation contents');
  const immutable = docs.map(({name,doc:{expires_at,...content}}) => [name,content]);
  const approval = hash(json(['macos-renewal-v1',edition,version,config.mode,config.update,config.pin,immutable])).toString('hex');
  const earliest = Math.min(...docs.map(d => d.expires));
  return {docs,pkg,source,approval,earliest};
}

function write(path, data) {
  fs.writeFileSync(path, data, {mode:0o600, flag:'wx', flush:true});
}
function syncDirectory(path) {
  const fd = fs.openSync(path, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function authorized(config, set, generation) {
  const {root} = config;
  check(line(join(root,'active')) === generation, 'active generation changed');
  check(line(join(root,'approval')) === set.approval, 'renewal not approved');
  check(set.earliest > Date.now(), 'authorization expired during renewal');
}

function renew(config, set, generation) {
  const {root,publisher} = config;
  const expiry = utc(Date.now() + 30 * day);
  const deadline = Date.parse(expiry);
  const key = signingKey(3,config.legacy);
  const keys = publisher && {ed:signingKey(4,publisher.ed),pq:signingKey(5,publisher.pq)};
  authorized(config,set,generation);
  const stage = fs.mkdtempSync(join(root,'generation-'));
  const next = join(root,'.renew.lock','next');
  let committed = false;
  try {
    write(join(stage,set.source.artifact),set.pkg);
    for (const {doc,meta,name,domain,expires,files} of set.docs) {
      authorized(config,set,generation);
      if (expires >= deadline) {
        for (const [file,bytes] of files) write(join(stage,file),bytes);
        continue;
      }
      const payload = json({...doc,expires_at:expiry});
      const signature = sign(null,Buffer.concat([Buffer.from(domain),payload]),key);
      const envelope = {payload:payload.toString('base64'),signature:signature.toString('base64')};
      const bytes = json(envelope);
      const installer = meta.kind === 'installer';
      const proof = keys && (installer ? signPackage(meta,bytes,keys) : publisherCompanion(meta,envelope,keys));
      for (const id of installer ? [name,current] : [name]) {
        write(join(stage,id),bytes);
        if (proof) write(join(stage,proofName(id)),proof);
      }
    }
    const renewed = inspect(config,stage);
    check(renewed.approval === set.approval && renewed.docs.every((d,i) =>
      d.expires === Math.max(set.docs[i].expires,deadline)));
    syncDirectory(stage);
    write(next,basename(stage) + '\n');
    syncDirectory(root);
    authorized(config,set,generation);
    fs.renameSync(next,join(root,'active'));
    committed = true;
    syncDirectory(root);
    return renewed;
  } finally {
    if (!committed) fs.rmSync(stage,{recursive:true,force:true});
  }
}

function run(config) {
  const {root,version,action,mode} = config;
  const generation = line(join(root,'active'));
  check(/^(initial|generation-[a-zA-Z0-9]{6})$/.test(generation),'invalid generation pointer');
  let set = inspect(config,join(root,generation));
  const remaining = set.earliest - Date.now();
  check(remaining > 0,'expired manifest');
  const alert = [1,5,10].find(days => remaining <= days * day) ?? null;
  let state = alert ? 'due' : 'current';
  if (action === 'renew') {
    if (alert) console.error(JSON.stringify({edition,version,alert_days:alert,expires_at:utc(set.earliest)}));
    authorized(config,set,generation);
    if (alert) {
      set = renew(config,set,generation);
      state = 'renewed';
    }
  }
  console.log(JSON.stringify({edition,version,mode,state,alert_days:state === 'renewed' ? null : alert,
    expires_at:utc(set.earliest),package_sha256:set.source.sha256,approval_sha384:set.approval}));
}

try {
  process.umask(0o077);
  const config = configuration(process.argv.slice(2));
  if (config.action === 'status') run(config);
  else {
    const lock = join(config.root,'.renew.lock');
    fs.mkdirSync(lock,{mode:0o700});
    try { run(config); } finally { fs.rmSync(lock,{recursive:true,force:true}); }
  }
} catch (error) {
  // Never echo input data, key paths or parser/crypto exceptions.
  console.error(error instanceof Rejected ? error.message : 'Renewal failed. Check spool, lock, pins and signing descriptors.');
  process.exitCode = 1;
}
