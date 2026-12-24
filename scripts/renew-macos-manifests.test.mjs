import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign, verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync,
  rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {openDocument, publisherCompanion, signPackage} from './signed-documents.mjs';

const edition = 'community';
const version = '1.2.3', prefix = edition + '-macos-', day = 86400000;
const cli = fileURLToPath(new URL('./renew-macos-manifests.mjs', import.meta.url));
const json = x => Buffer.from(JSON.stringify(x));
const raw = k => k.export({format:'raw-public'}).toString('base64');
const expires = days => new Date(Date.now() + days * day).toISOString().replace(/\.\d{3}Z$/, 'Z');

function fixture(t, days = 4, hybrid = false) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'macos-renew-')));
  t.after(() => rmSync(root, {force:true, recursive:true}));
  const base = join(root, 'initial');
  mkdirSync(base, {mode:0o700});
  const write = (file, data) => writeFileSync(file, data, {mode:0o600});
  write(join(root, 'active'), 'initial\n');
  const pairs = ['ed25519', 'ed25519', 'slh-dsa-sha2-256s'].map(type => generateKeyPairSync(type));
  const keys = {ed:pairs[1].privateKey, pq:pairs[2].privateKey};
  const pub = {ed:pairs[1].publicKey, pq:pairs[2].publicKey};
  const env = {MILVAGO_UPDATE_PUBLIC_KEY:raw(pairs[0].publicKey)};
  if (hybrid) env.MILVAGO_PUBLISHER_V2 = ['test','3',raw(pub.ed),raw(pub.pq)].join(':');
  const paths = pairs.map(({privateKey}, i) => {
    const path = join(root, 'test-' + i);
    write(path, privateKey.export({format:'der', type:'pkcs8'}));
    return path;
  });
  const pkg = Buffer.from('xar!fixture');
  const artifact = 'milvago-' + edition + '-' + version + '-macos.pkg';
  write(join(base, artifact), pkg);
  const sha256 = createHash('sha256').update(pkg).digest('hex');
  const shared = {edition, platform:'macos', expires_at:expires(days)};
  const source = {schema:1, kind:'macos-installer-source', ...shared, version, format:'pkg',
    artifact, sha256, size:pkg.length};
  const campaign = {format:'pkg', version, ...shared, protocol:2, sha256, size:pkg.length,
    artifact:'/v2/update/artifact/' + sha256, rollback_from:[]};
  const arch = ['aarch64-apple-darwin','x86_64-apple-darwin'];
  const role = id => ({bytes:512,sha256:id.repeat(64),cdhashes:[id.repeat(40)]});
  const runtime = architectures => ({...shared, release:version, kind:'macos-runtime-release', schema:2,
    team_id:'ABCDEFGHIJ', source_sha256:'a'.repeat(64), architectures, agent:role(architectures[0] === arch[0] ? 'a' : 'b'),
    agent_cdhashes:['a'.repeat(40),'b'.repeat(40)],application:{app:role('1'),safari:role('2')},
    helpers:{flow:role('3'),review:role('4'),verifier:role('5')}});
  const docs = [
    ['installer','macos',version + '-source', source, 'milvago.macos-installer-source.v1\0'],
    ['release','macos','update',campaign,''],
    ...arch.map(a => ['runtime',a,version + '-runtime-' + a, runtime([a]), 'milvago.macos-runtime-release.v2\0'])
  ];
  function seal([kind,scope,name,doc,domain]) {
    const message = json(doc);
    const signature = sign(null, Buffer.concat([Buffer.from(domain),message]), pairs[0].privateKey);
    const envelope = {payload:message.toString('base64'),signature:signature.toString('base64')};
    const bytes = Buffer.concat([json(envelope), Buffer.from('\n')]);
    const meta = {kind,scope,edition,keyset:'test',revision:'3'};
    const proof = hybrid && (kind === 'installer' ? signPackage(meta,bytes,keys) : publisherCompanion(meta,envelope,keys));
    for (const id of kind === 'installer' ? [name, 'current-source'] : [name]) {
      write(join(base,prefix + id + '.json'),bytes);
      if (hybrid) write(join(base,prefix + id + '.v2.json'),proof);
    }
  }
  docs.forEach(seal);
  function run(action, files = []) {
    const fds = files.map(file => openSync(file,'r'));
    try {
      return spawnSync(process.execPath,[cli,action,root,version,hybrid ? 'hybrid' : 'classic'],
        {env, stdio:['ignore','pipe','pipe',...fds], encoding:'utf8', timeout:60000});
    } finally { fds.forEach(fd => closeSync(fd)); }
  }
  function ok(action, files) {
    const result = run(action, files);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  function approve() {
    const status = ok('status');
    assert.match(status.approval_sha384, /^[0-9a-f]{96}$/);
    write(join(root,'approval'),status.approval_sha384 + '\n');
    return status;
  }
  function refused(files = paths) {
    const result = run('renew',files);
    assert.equal(result.status,1);
    assert.equal(readFileSync(join(root,'active'),'utf8'),'initial\n');
    assert.deepEqual(readdirSync(root).filter(n => n.startsWith('generation-')),[]);
  }
  return {root,base,paths,approve,ok,refused,seal,docs,env,write,artifact,pkg,pairs,pub};
}

for (const hybrid of [false,true]) test('renews a complete approved set once, hybrid=' + hybrid, t => {
  const f = fixture(t,4,hybrid);
  const before = f.approve();
  assert.equal(before.alert_days,5);
  const result = f.ok('renew',f.paths);
  assert.equal(result.state,'renewed');
  const active = readFileSync(join(f.root,'active'),'utf8').trim();
  assert.match(active,/^generation-[a-zA-Z0-9]+$/);
  const read = name => readFileSync(join(f.root,active,name));
  assert.deepEqual(read(f.artifact),f.pkg);
  assert.deepEqual(read(prefix + version + '-source.json'),read(prefix + 'current-source.json'));
  for (const [kind,scope,name,doc,domain] of f.docs) {
    const bytes = read(prefix + name + '.json');
    const envelope = JSON.parse(bytes);
    const message = Buffer.from(envelope.payload,'base64');
    assert.ok(verify(null,Buffer.concat([Buffer.from(domain),message]),f.pairs[0].publicKey,
      Buffer.from(envelope.signature,'base64')));
    assert.deepEqual(JSON.parse(message), {...doc,expires_at:result.expires_at});
    if (hybrid) {
      const expected = {kind,scope,edition,keyset:'test',revision:'3',organization:'publisher'};
      const opened = openDocument(expected,read(prefix + name + '.v2.json'),f.pub);
      assert.deepEqual(opened,kind === 'installer' ? createHash('sha384').update(bytes).digest() :
        json([envelope.payload,envelope.signature]));
    }
  }
  const remaining = Date.parse(result.expires_at) - Date.now();
  assert.ok(remaining > 29 * day && remaining <= 30 * day);
  assert.equal(f.ok('status').approval_sha384,before.approval_sha384);
  assert.equal(f.ok('renew').state,'current');
  assert.equal(readFileSync(join(f.root,'active'),'utf8').trim(),active);
});

test('requires a current independent approval and the matching signing key', t => {
  const f = fixture(t,10);
  f.refused();
  assert.equal(f.approve().alert_days,10);
  f.refused([f.paths[1]]);
  f.write(join(f.root,'approval'),'disabled\n');
  f.refused();
  f.approve();
  f.docs[2][3].agent.bytes++;
  f.seal(f.docs[2]);
  assert.equal(f.ok('status').state,'due');
  f.refused();
});

test('refuses expiry, rollback and architecture substitution even with genuine signatures', t => {
  const f = fixture(t,1);
  assert.equal(f.approve().alert_days,1);
  for (const [i,change] of [[1,{expires_at:expires(-1)}],[1,{rollback_from:['3.0.0']}],
    [2,{architectures:f.docs[3][3].architectures}],[2,{expires_at:'2027-02-31T00:00:00Z'}]]) {
    const copy = [...f.docs[i]];
    copy[3] = {...copy[3],...change};
    f.seal(copy);
    assert.throws(() => f.ok('status'));
    f.refused();
    f.seal(f.docs[i]);
  }
});

test('rejects changed package, locked spool, symlinks and unpromoted sources', t => {
  const f = fixture(t);
  f.approve();
  mkdirSync(join(f.root,'.renew.lock'));
  f.refused();
  rmSync(join(f.root,'.renew.lock'),{recursive:true});
  f.write(join(f.base,f.artifact),'xar!changed');
  f.refused();
  f.write(join(f.base,f.artifact),f.pkg);
  const current = join(f.base,prefix+'current-source.json');
  f.write(current,'{}');
  f.refused();
  rmSync(current);
  symlinkSync(prefix+version+'-source.json',current);
  f.refused();
});

test('never falls back from hybrid to classic', t => {
  const f = fixture(t,7,true);
  f.approve();
  const companion = join(f.base,prefix+'current-source.v2.json');
  const saved = readFileSync(companion);
  f.write(companion,readFileSync(join(f.base,prefix+'update.v2.json')));
  f.refused();
  f.write(companion,saved);
  f.refused([f.paths[0],f.paths[0],f.paths[2]]);
  delete f.env.MILVAGO_PUBLISHER_V2;
  f.refused();
});

test('rejects unsafe authorization files, invalid envelopes and malformed runtime fields', t => {
  const f = fixture(t);
  f.approve();
  const approval = join(f.root,'approval');
  chmodSync(approval,0o644);
  f.refused();
  chmodSync(approval,0o600);
  const campaign = join(f.base,prefix+'update.json');
  const envelope = JSON.parse(readFileSync(campaign));
  f.write(campaign,json({...envelope,signature:Buffer.alloc(64).toString('base64')}));
  f.refused();
  f.write(campaign,'{"payload":"invalid",' + JSON.stringify(envelope).slice(1));
  f.refused();
  f.seal(f.docs[1]);
  for (const helpers of [null, [], 'invalid']) {
    f.docs[2][3].helpers = helpers;
    f.seal(f.docs[2]);
    assert.throws(() => f.ok('status'));
  }
});

test('preserves a longer signed deadline when another document is due', t => {
  const f = fixture(t,9);
  f.docs[1][3].expires_at = expires(45);
  f.seal(f.docs[1]);
  f.approve();
  assert.equal(f.ok('renew',f.paths).state,'renewed');
  const active = readFileSync(join(f.root,'active'),'utf8').trim();
  const name = prefix + 'update.json';
  assert.deepEqual(readFileSync(join(f.root,active,name)),readFileSync(join(f.base,name)));
  assert.equal(f.ok('renew').state,'current');
});

test('outside the renewal window no signing descriptors are needed', t => {
  const f = fixture(t,11);
  assert.equal(f.approve().alert_days,null);
  assert.equal(f.ok('renew').state,'current');
  assert.equal(readFileSync(join(f.root,'active'),'utf8'),'initial\n');
});

