import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, lstatSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { serializeInstallationSourceManifest, verifyInstallationSource } from './install-source.mjs';
import { renderInstallationSourceBootstrap, installationSourceWorkerProgram, installationBootstrapNodeImage } from './install-bootstrap.mjs';

const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const key = pair.publicKey.export({ type: 'spki', format: 'pem' });
const hash = value => createHash('sha256').update(value).digest('hex');
const base = { product: 'milvago', sourceCommit: 'a'.repeat(40), publicKeyPath: 'cosign.pub', publicKeySha256: hash(key),
  requiredFiles: ['scripts/install.sh'], entrypoint: 'scripts/install.sh' };
function fixture(check) {
  const root = mkdtempSync(join(tmpdir(), 'milvago-bootstrap-unit-'));
  const incoming = join(root, 'incoming'), destination = join(root, 'snapshot');
  mkdirSync(incoming, { mode: 0o700 });mkdirSync(destination, { mode: 0o700 });mkdirSync(join(incoming, 'scripts'), { mode: 0o700 });
  const data = new Map([['cosign.pub', key], ['scripts/install.sh', '#!/bin/bash\nprintf admitted\\n\n'],
    ['scripts/install-source.mjs', 'throw Error("The incoming verifier must never be imported.");\n']]);
  for (const [path, bytes] of data) writeFileSync(join(incoming, path), bytes, { mode: 0o644 });
  const manifest = serializeInstallationSourceManifest({ schema: 1, kind: 'milvago.installation-source', product: base.product,
    sourceCommit: base.sourceCommit, files: [...data].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([path, bytes]) => ({ path, bytes: Buffer.byteLength(bytes), sha256: hash(bytes) })) });
  writeFileSync(join(incoming, 'installation-source.json'), manifest, { mode: 0o644 });
  writeFileSync(join(incoming, 'installation-source.sig'), sign('sha256', manifest, pair.privateKey).toString('base64'), { mode: 0o644 });
  const run = program => spawnSync(process.execPath, ['--input-type=module'], { input: program,
    env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, MILVAGO_SOURCE_INCOMING: incoming, MILVAGO_SOURCE_SNAPSHOT: destination },
    encoding: 'utf8', timeout: 5000, maxBuffer: 16384 });
  const unlock = path => {
    const stat = lstatSync(path);
    if (stat.isDirectory() && !stat.isSymbolicLink()) { chmodSync(path, 0o700);for (const name of readdirSync(path)) unlock(join(path, name)); }
  };
  try { check({ root, incoming, destination, run }); }
  finally { unlock(root);rmSync(root, { recursive: true, force: true }); }
}

test('the embedded standalone worker authenticates without importing anything from the incoming package', () => fixture(({ destination, run }) => {
  const result = run(installationSourceWorkerProgram(base));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  const receipt = JSON.parse(result.stdout);
  assert.equal(receipt.sourceCommit, base.sourceCommit);assert.equal(receipt.files, 3);
  const { entrypoint, ...policy } = base;
  assert.deepEqual(receipt, verifyInstallationSource({ ...policy, directory: destination, requiredFiles: ['cosign.pub', 'scripts/install.sh'] }));
  assert.match(readFileSync(join(destination, 'scripts/install-source.mjs'), 'utf8'), /must never be imported/);
}));

test('tampering refuses before the embedded worker creates a snapshot or returns a receipt', () => fixture(({ incoming, destination, run }) => {
  writeFileSync(join(incoming, 'scripts/install.sh'), 'touch unexpected\n');
  const result = run(installationSourceWorkerProgram(base));
  assert.equal(result.status, 1);assert.equal(result.stdout, '');assert.equal(result.stderr, 'Source bootstrap unavailable.\n');
  assert.deepEqual(readdirSync(destination), []);
}));

test('bootstrap code carries its verifier, pinned tool and authority before loading the fixed entrypoint', () => {
  const script = renderInstallationSourceBootstrap(base);
  const syntax = spawnSync('/bin/bash', ['-n'], { input: script, encoding: 'utf8', timeout: 3000 });
  assert.equal(syntax.status, 0, syntax.stderr);
  assert.ok(script.includes(installationBootstrapNodeImage));
  assert.ok(script.includes('function verifyInstallationSource('));
  assert.ok(script.includes('function materializeInstallationSource('));
  assert.ok(script.includes('"publicKeySha256":"' + base.publicKeySha256 + '"'));
  assert.ok(script.indexOf('mvb_worker_finish_directory "$bootstrap_task"') < script.indexOf('HOME=/nonexistent TMPDIR=/tmp bash "$bootstrap_snapshot/'));
  assert.ok(script.includes('--authenticated-source-directory "$bootstrap_snapshot"'));
});

test('policy values cannot inject script paths, commands, authority aliases or untyped input', () => {
  for (const change of [value => { value.product = {}; }, value => { value.sourceCommit = '0'.repeat(40); },
    value => { value.entrypoint = '../escape.sh'; }, value => { value.entrypoint = 'scripts/a.sh;touch bad'; },
    value => { value.publicKeyPath = 'private.key'; }, value => { value.publicKeySha256 = '0'.repeat(64); },
    value => { value.requiredFiles = []; }, value => { value.requiredFiles = 'scripts/install.sh'; },
    value => { value.requiredFiles = ['scripts/a.mjs', 'scripts/a.mjs']; }, value => { value.extra = true; }]) {
    const options = structuredClone(base);change(options);
    assert.throws(() => renderInstallationSourceBootstrap(options));
  }
});
