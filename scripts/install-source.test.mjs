import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, lstatSync, chmodSync, symlinkSync, linkSync, unlinkSync, rmSync, rmdirSync, truncateSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { serializeInstallationSourceManifest, verifyInstallationSource, materializeInstallationSource } from './install-source.mjs';

const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' });
const hash = value => createHash('sha256').update(value).digest('hex');
const sourceCommit = 'a'.repeat(40);
const error = /^Error: Installation source authentication failed\.$/;
function fixture(check) {
  const directory = mkdtempSync(join(tmpdir(), 'milvago-source-auth-'));
  chmodSync(directory, 0o700);
  mkdirSync(join(directory, 'scripts'), { mode: 0o700 });
  mkdirSync(join(directory, 'theme'), { mode: 0o700 });
  const values = new Map([['cosign.pub', publicKey], ['scripts/bootstrap.mjs', 'export const synthetic = true;\n'], ['theme/login.properties', 'fixture=value\n']]);
  for (const [path, bytes] of values) writeFileSync(join(directory, path), bytes, { mode: 0o644 });
  const manifest = { schema: 1, kind: 'milvago.installation-source', product: 'milvago', sourceCommit,
    files: [...values].map(([path, bytes]) => ({ path, bytes: Buffer.byteLength(bytes), sha256: hash(bytes) })) };
  const options = { directory, product: 'milvago', sourceCommit, publicKeyPath: 'cosign.pub', publicKeySha256: hash(publicKey),
    requiredFiles: ['scripts/bootstrap.mjs', 'theme/login.properties'] };
  const signed = raw => {
    writeFileSync(join(directory, 'installation-source.json'), raw, { mode: 0o644 });
    writeFileSync(join(directory, 'installation-source.sig'), sign('sha256', raw, pair.privateKey).toString('base64'), { mode: 0o644 });
  };
  signed(serializeInstallationSourceManifest(manifest));
  try { check({ directory, manifest, options, signed }); }
  finally { rmSync(directory, { recursive: true, force: true }); }
}

function snapshot(check) {
  const destination = mkdtempSync(join(tmpdir(), 'milvago-source-copy-'));
  chmodSync(destination, 0o700);
  const unlock = path => {
    const stat = lstatSync(path);
    if (stat.isDirectory() && !stat.isSymbolicLink()) {
      chmodSync(path, 0o700);
      for (const name of readdirSync(path)) unlock(join(path, name));
    }
  };
  try { fixture(context => check({ ...context, destination })); }
  finally { unlock(destination);rmSync(destination, { recursive: true, force: true }); }
}

test('a pinned P256 signature authenticates every declared byte without modifying the package', () => fixture(({ directory, options }) => {
  const snapshot = () => ['cosign.pub', 'scripts/bootstrap.mjs', 'theme/login.properties', 'installation-source.json', 'installation-source.sig']
    .map(path => [path, readFileSync(join(directory, path)).toString('base64'), lstatSync(join(directory, path)).mode]);
  const before = snapshot();
  const result = verifyInstallationSource(options);
  assert.equal(result.product, 'milvago');
  assert.equal(result.sourceCommit, sourceCommit);
  assert.equal(result.files, 3);
  assert.equal(result.manifestSha256, hash(readFileSync(join(directory, 'installation-source.json'))));
  assert.ok(Object.isFrozen(result));
  assert.deepEqual(snapshot(), before);
}));

test('a changed helper cannot execute by reusing an authentic manifest', () => fixture(({ directory, options }) => {
  writeFileSync(join(directory, 'scripts/bootstrap.mjs'), 'throw Error("changed");\n');
  assert.throws(() => verifyInstallationSource(options), error);
}));

test('an unlisted helper, missing required file or foreign expected revision refuses admission', () => {
  for (const fault of ['extra', 'missing', 'required', 'revision', 'product', 'key-pin']) fixture(({ directory, options }) => {
    if (fault === 'extra') writeFileSync(join(directory, 'scripts/unlisted.mjs'), 'export {};\n', { mode: 0o644 });
    if (fault === 'missing') unlinkSync(join(directory, 'scripts/bootstrap.mjs'));
    if (fault === 'required') options.requiredFiles.push('scripts/absent.mjs');
    if (fault === 'revision') options.sourceCommit = 'b'.repeat(40);
    if (fault === 'product') options.product = 'other-product';
    if (fault === 'key-pin') options.publicKeySha256 = 'c'.repeat(64);
    assert.throws(() => verifyInstallationSource(options), error, fault);
  });
});

test('replacement public keys and signatures cannot choose the trust root', () => fixture(({ directory, manifest, options, signed }) => {
  const foreign = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const replacement = foreign.publicKey.export({ type: 'spki', format: 'pem' });
  writeFileSync(join(directory, 'cosign.pub'), replacement);
  manifest.files[0] = { path: 'cosign.pub', bytes: Buffer.byteLength(replacement), sha256: hash(replacement) };
  const raw = serializeInstallationSourceManifest(manifest);
  signed(raw);
  writeFileSync(join(directory, 'installation-source.sig'), sign('sha256', raw, foreign.privateKey).toString('base64'));
  assert.throws(() => verifyInstallationSource(options), error);
}));

test('a wrong-curve public key refuses even with a matching external fingerprint', () => fixture(({ directory, manifest, options }) => {
  const foreign = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const replacement = foreign.publicKey.export({ type: 'spki', format: 'pem' });
  writeFileSync(join(directory, 'cosign.pub'), replacement);
  options.publicKeySha256 = hash(replacement);
  manifest.files[0] = { path: 'cosign.pub', bytes: Buffer.byteLength(replacement), sha256: hash(replacement) };
  const raw = serializeInstallationSourceManifest(manifest);
  writeFileSync(join(directory, 'installation-source.json'), raw);
  writeFileSync(join(directory, 'installation-source.sig'), sign('sha256', raw, foreign.privateKey).toString('base64'));
  assert.throws(() => verifyInstallationSource(options), error);
}));

test('private PEM material is never accepted as a public verification key', () => fixture(({ directory, manifest, options, signed }) => {
  const privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  writeFileSync(join(directory, 'cosign.pub'), privatePem);
  options.publicKeySha256 = hash(privatePem);
  manifest.files[0] = { path: 'cosign.pub', bytes: Buffer.byteLength(privatePem), sha256: hash(privatePem) };
  signed(serializeInstallationSourceManifest(manifest));
  assert.throws(() => verifyInstallationSource(options), error);
}));

test('invalid UTF8, signatures and noncanonical signed JSON fail with static diagnostics', () => {
  for (const fault of ['signature', 'base64', 'utf8', 'duplicate-field', 'pretty', 'crlf', 'extra-field']) fixture(({ directory, manifest, options, signed }) => {
    if (fault === 'signature') writeFileSync(join(directory, 'installation-source.sig'), Buffer.alloc(72, 1).toString('base64'));
    if (fault === 'base64') writeFileSync(join(directory, 'installation-source.sig'), '***');
    if (fault === 'utf8') signed(Buffer.from([0xff, 0xfe]));
    if (fault === 'duplicate-field') signed(Buffer.from(JSON.stringify(manifest).replace('"schema":1', '"schema":1,"schema":1') + '\n'));
    if (fault === 'pretty') signed(Buffer.from(JSON.stringify(manifest, null, 2) + '\n'));
    if (fault === 'crlf') signed(Buffer.from(JSON.stringify(manifest) + '\r\n'));
    if (fault === 'extra-field') signed(Buffer.from(JSON.stringify({ ...manifest, unexpected: true }) + '\n'));
    assert.throws(() => verifyInstallationSource(options), error, fault);
  });
});

test('links and special files refuse before any read can block or follow another file', () => {
  for (const fault of ['symlink', 'hardlink', 'fifo', 'manifest-link', 'directory-link']) fixture(({ directory, options }) => {
    const original = join(directory, 'scripts/bootstrap.mjs');
    if (fault === 'manifest-link') {
      const path = join(directory, 'installation-source.json');
      const bytes = readFileSync(path);unlinkSync(path);
      writeFileSync(join(directory, 'other'), bytes);symlinkSync(join(directory, 'other'), path);
    } else if (fault === 'directory-link') {
      mkdirSync(join(directory, 'other'), { mode: 0o700 });
      unlinkSync(original);rmdirSync(join(directory, 'scripts'));symlinkSync(join(directory, 'other'), join(directory, 'scripts'));
    } else {
      const bytes = readFileSync(original);unlinkSync(original);
      if (fault === 'fifo') assert.equal(spawnSync('mkfifo', [original], { timeout: 1000 }).status, 0);
      else {
        writeFileSync(join(directory, 'other'), bytes, { mode: 0o644 });
        if (fault === 'hardlink') linkSync(join(directory, 'other'), original);
        else symlinkSync(join(directory, 'other'), original);
      }
    }
    const started = performance.now();
    assert.throws(() => verifyInstallationSource(options), error, fault);
    assert.ok(performance.now() - started < 500, fault);
  });
});

test('group-writable assets, nested directories and nonsticky ancestors refuse', () => {
  for (const fault of ['file', 'directory', 'root', 'ancestor']) fixture(({ directory, options }) => {
    if (fault === 'file') chmodSync(join(directory, 'scripts/bootstrap.mjs'), 0o664);
    if (fault === 'directory') chmodSync(join(directory, 'scripts'), 0o777);
    if (fault === 'root') chmodSync(directory, 0o777);
    if (fault === 'ancestor') {
      const parent = join(directory, 'writable');mkdirSync(parent);chmodSync(parent, 0o777);
      const nested = join(parent, 'protected');mkdirSync(nested, { mode: 0o700 });options.directory = nested;
    }
    assert.throws(() => verifyInstallationSource(options), error, fault);
  });
});

test('signed digest or size mismatch and sparse oversized files do not pass admission', () => {
  for (const fault of ['digest', 'size', 'oversized']) fixture(({ directory, manifest, options, signed }) => {
    if (fault === 'digest') manifest.files[1].sha256 = 'd'.repeat(64);
    if (fault === 'size') manifest.files[1].bytes++;
    if (fault === 'oversized') truncateSync(join(directory, 'scripts/bootstrap.mjs'), 4 * 1024 * 1024 + 1);
    else signed(serializeInstallationSourceManifest(manifest));
    assert.throws(() => verifyInstallationSource(options), error, fault);
  });
});

test('manifest paths and typed limits refuse traversal, media objects and ambiguous collections', () => fixture(({ manifest }) => {
  for (const path of ['../outside', '/outside', 'scripts/../outside', 'scripts//helper.mjs', 'C:\\outside', 'scripts/.env', 'private.key', 'a\nb', 'scripts/é.mjs']) {
    const changed = structuredClone(manifest);changed.files[1].path = path;
    assert.throws(() => serializeInstallationSourceManifest(changed), error, path);
  }
  for (const change of [value => { value.sourceCommit = {}; }, value => { value.product = ['milvago']; },
    value => { value.files = {}; }, value => { value.files[0].bytes = '12'; }, value => { value.files[0].bytes = -1; },
    value => { value.files[0].bytes = Number.MAX_SAFE_INTEGER; }, value => { value.files[0].sha256 = '0'.repeat(64); },
    value => { value.files.push(value.files[0]); }, value => { value.files.reverse(); }, value => { value.schema = 2; }]) {
    const changed = structuredClone(manifest);change(changed);
    assert.throws(() => serializeInstallationSourceManifest(changed), error);
  }
}));

test('unexpected files are rejected even when they could be ignored by an import closure', () => fixture(({ directory, options }) => {
  writeFileSync(join(directory, 'unlisted-runtime.json'), '{}', { mode: 0o644 });
  assert.throws(() => verifyInstallationSource(options), error);
  assert.ok(readdirSync(directory).includes('unlisted-runtime.json'));
}));

test('the serializer cannot emit a manifest beyond the readers file, byte or metadata bounds', () => fixture(({ manifest }) => {
  const emptyHash = hash(Buffer.alloc(0));
  const many = structuredClone(manifest);
  many.files = Array.from({ length: 257 }, (_, index) => ({ path: 'file-' + String(index).padStart(3, '0'), bytes: 0, sha256: emptyHash }));
  assert.throws(() => serializeInstallationSourceManifest(many), error);
  const large = structuredClone(manifest);
  large.files = Array.from({ length: 5 }, (_, index) => ({ path: 'file-' + index, bytes: 4 * 1024 * 1024, sha256: emptyHash }));
  assert.throws(() => serializeInstallationSourceManifest(large), error);
  const metadata = structuredClone(manifest);
  const prefix = ('d'.repeat(100) + '/').repeat(5);
  metadata.files = Array.from({ length: 256 }, (_, index) => ({ path: prefix + 'file-' + String(index).padStart(3, '0'), bytes: 0, sha256: emptyHash }));
  assert.throws(() => serializeInstallationSourceManifest(metadata), error);
}));

test('unlisted empty directories do not become trusted package namespaces', () => fixture(({ directory, options }) => {
  mkdirSync(join(directory, 'unlisted'), { mode: 0o700 });
  assert.throws(() => verifyInstallationSource(options), error);
}));

test('filesystem inventory refuses surplus entries within its bounded admission budget', () => fixture(({ directory, options }) => {
  for (let index = 0; index < 1000; index++) writeFileSync(join(directory, 'extra-' + String(index).padStart(4, '0')), '', { mode: 0o600 });
  const started = performance.now();
  assert.throws(() => verifyInstallationSource(options), error);
  assert.ok(performance.now() - started < 1000);
}));

test('required contract types and canonical directory coordinates cannot weaken the verifier', () => fixture(({ options }) => {
  for (const change of [value => { value.requiredFiles = []; }, value => { value.requiredFiles = 'scripts/bootstrap.mjs'; },
    value => { value.requiredFiles = [value.requiredFiles[0], value.requiredFiles[0]]; }, value => { value.publicKeyPath = '../cosign.pub'; },
    value => { value.publicKeySha256 = '0'.repeat(64); }, value => { value.directory += '/.'; }, value => { value.directory = '/'; }, value => { value.extra = true; }]) {
    const changed = structuredClone(options);change(changed);
    assert.throws(() => verifyInstallationSource(changed), error);
  }
}));

test('a separate synced snapshot preserves the admitted bytes when the incoming package changes later', () => snapshot(({ directory, destination, options }) => {
  const before = readFileSync(join(directory, 'scripts/bootstrap.mjs'));
  const receipt = materializeInstallationSource({ ...options, destination });
  assert.deepEqual(receipt, verifyInstallationSource({ ...options, directory: destination }));
  assert.notEqual(lstatSync(join(directory, 'scripts/bootstrap.mjs')).ino, lstatSync(join(destination, 'scripts/bootstrap.mjs')).ino);
  assert.equal(lstatSync(destination).mode & 0o777, 0o500);
  assert.equal(lstatSync(join(destination, 'scripts')).mode & 0o777, 0o555);
  assert.equal(lstatSync(join(destination, 'scripts/bootstrap.mjs')).mode & 0o777, 0o444);
  writeFileSync(join(directory, 'scripts/bootstrap.mjs'), 'throw Error("late input mutation");\n');
  assert.throws(() => verifyInstallationSource(options), error);
  assert.deepEqual(readFileSync(join(destination, 'scripts/bootstrap.mjs')), before);
  assert.deepEqual(verifyInstallationSource({ ...options, directory: destination }), receipt);
}));

test('unauthenticated source does not create any snapshot file', () => snapshot(({ directory, destination, options }) => {
  writeFileSync(join(directory, 'scripts/bootstrap.mjs'), 'changed before admission');
  assert.throws(() => materializeInstallationSource({ ...options, destination }), error);
  assert.deepEqual(readdirSync(destination), []);
}));

test('a nonempty destination is preserved instead of merged or overwritten', () => snapshot(({ destination, options }) => {
  const marker = join(destination, 'operator-data');
  writeFileSync(marker, 'preserve existing data', { mode: 0o600 });
  assert.throws(() => materializeInstallationSource({ ...options, destination }), error);
  assert.deepEqual(readdirSync(destination), ['operator-data']);
  assert.equal(readFileSync(marker, 'utf8'), 'preserve existing data');
}));

test('destination aliases and writable roots cannot become authenticated snapshots', () => {
  for (const fault of ['same', 'symlink', 'writable', 'ancestor']) snapshot(({ directory, destination, options }) => {
    let target = destination;
    if (fault === 'same') target = directory;
    if (fault === 'symlink') { target = join(directory, 'output-link');symlinkSync(destination, target); }
    if (fault === 'writable') chmodSync(destination, 0o777);
    if (fault === 'ancestor') target = tmpdir();
    assert.throws(() => materializeInstallationSource({ ...options, destination: target }), error, fault);
    assert.deepEqual(readdirSync(destination), [], fault);
  });
});
