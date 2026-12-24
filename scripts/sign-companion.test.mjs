import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {closeSync, mkdtempSync, openSync, rmSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {openDocument} from './signed-documents.mjs';

test('offline installer signing checks the approved digest, private keys and public pin', t => {
  const root = mkdtempSync(join(tmpdir(), 'publisher-'));
  t.after(() => rmSync(root, {force:true, recursive:true}));
  const pairs = ['ed25519', 'slh-dsa-sha2-256s'].map(type => generateKeyPairSync(type));
  const paths = pairs.map(({privateKey}, i) => {
    const file = join(root, String(i));
    writeFileSync(file, privateKey.export({format:'der', type:'pkcs8'}), {mode:0o600});
    return file;
  });
  const pin = ['test', '7', ...pairs.map(p => p.publicKey.export({format:'raw-public'}).toString('base64'))].join(':');
  const input = Buffer.from(JSON.stringify({version:'1.0.0',artifact:'test.tar',sha256:'a'.repeat(64),size:23}));
  const digest = createHash('sha384').update(input).digest('hex');
  const legacy = generateKeyPairSync('ed25519');
  function execute(hash, trust, files = paths, data = input, platform = 'linux', kind = 'installer') {
    const fds = files.map(file => openSync(file,'r'));
    try {
      return spawnSync(process.execPath, [fileURLToPath(new URL('./sign-companion.mjs', import.meta.url)),
        kind, 'community', platform, hash], {input:data, env:{MILVAGO_PUBLISHER_V2:trust,
        MILVAGO_UPDATE_PUBLIC_KEY:legacy.publicKey.export({format:'raw-public'}).toString('base64')},
        stdio:['pipe','pipe','pipe',...fds], timeout:30000});
    } finally { fds.forEach(fd => closeSync(fd)); }
  }
  const msg = Buffer.from(JSON.stringify({schema:1,kind:'macos-installer-source',edition:'community',platform:'macos'}));
  for (const domain of ['milvago.macos-installer-source.v1\0','']) {
    const sig = sign(null,Buffer.concat([Buffer.from(domain),msg]),legacy.privateKey);
    const source = Buffer.from(JSON.stringify({payload:msg.toString('base64'),signature:sig.toString('base64')}));
    const signed = execute(createHash('sha384').update(source).digest('hex'),pin,paths,source,'macos');
    assert.equal(signed.status,domain ? 0 : 1);
    if (!domain) assert.equal(signed.stdout.length,0);
  }
  const next = generateKeyPairSync('ed25519').publicKey.export({format:'raw-public'}).toString('base64');
  const current = legacy.publicKey.export({format:'raw-public'}).toString('base64');
  const expiry = new Date(Date.now()+3600_000).toISOString();
  for (const [destination, expires, ok] of [
    [next, expiry, true], [current, expiry, false], [pin.split(':')[2], expiry, false],
    [next, '2000-01-01T00:00:00Z', false], [Buffer.alloc(32).toString('base64'), expiry, false],
    [null, expiry, false], [next, {}, false]
  ]) {
    const body = Buffer.from(JSON.stringify({next_public_key:destination,expires_at:expires}));
    const data = Buffer.from(JSON.stringify({payload:body.toString('base64'),
      signature:sign(null,body,legacy.privateKey).toString('base64')}));
    const result = execute(createHash('sha384').update(data).digest('hex'),pin,paths,data,'endpoint','anchor');
    assert.equal(result.status,ok ? 0 : 1);
    if (!ok) assert.equal(result.stdout.length,0);
    else {
      const expected = {kind:'anchor',edition:'community',organization:'publisher',scope:'endpoint',revision:'7',keyset:'test'};
      const opened = openDocument(expected,result.stdout,{ed:pairs[0].publicKey,pq:pairs[1].publicKey});
      assert.deepEqual(JSON.parse(opened),Object.values(JSON.parse(data)));
    }
  }
  const target='x86_64-apple-darwin';
  const runtime=Buffer.from(JSON.stringify({kind:'macos-runtime-release',schema:2,platform:'macos',edition:'community',
    release:'1.2.3',architectures:[target],expires_at:expiry}));
  for (const [prefix,arch,ok] of [['milvago.macos-runtime-release.v2\0',target,true],
    ['milvago.macos-runtime-release.v2\0','aarch64-apple-darwin',false],['',target,false]]) {
    const data=Buffer.from(JSON.stringify({payload:runtime.toString('base64'),
      signature:sign(null,Buffer.concat([Buffer.from(prefix),runtime]),legacy.privateKey).toString('base64')}));
    const result=execute(createHash('sha384').update(data).digest('hex'),pin,paths,data,arch,'runtime');
    assert.equal(result.status,ok?0:1);
    if (!ok) assert.equal(result.stdout.length,0);
    else {
      const meta={kind:'runtime',edition:'community',organization:'publisher',scope:arch,revision:'7',keyset:'test'};
      assert.deepEqual(JSON.parse(openDocument(meta,result.stdout,{ed:pairs[0].publicKey,pq:pairs[1].publicKey})),Object.values(JSON.parse(data)));
    }
  }
  const ok = execute(digest,pin);
  assert.equal(ok.status,0,ok.stderr.toString());
  const meta = {kind:'installer',edition:'community',organization:'publisher',scope:'linux',revision:'7',keyset:'test'};
  assert.deepEqual(openDocument(meta, ok.stdout, {ed:pairs[0].publicKey,pq:pairs[1].publicKey}), Buffer.from(digest,'hex'));
  for (const bad of [execute('0'.repeat(96),pin),execute(digest,pin+'x'),execute(digest,pin,[...paths].reverse())]) {
    assert.equal(bad.status,1);
    assert.equal(bad.stdout.length,0);
  }
});
