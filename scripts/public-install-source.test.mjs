import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, symlinkSync, linkSync, chmodSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { collectPublicInstallationSource, decodePublicInstallationSource, verifyPublicInstallationSource,
  refreshPublicInstallationSource, publicInstallationSourceProgram, publicInstallationSourceSeeds } from './public-install-source.mjs';

const revision = 'a'.repeat(40), sha = value => createHash('sha256').update(value).digest('hex');
function workspace(check) {
  const root = mkdtempSync(join(tmpdir(), 'public-source-'));
  try {
    const source = join(root, 'source'), target = join(root, 'target');
    mkdirSync(source, { mode: 0o700 }); mkdirSync(target, { mode: 0o700 });
    for (const name of publicInstallationSourceSeeds) {
      const path = join(source, name); mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
      writeFileSync(path, name.endsWith('.mjs') ? 'export const syntheticFixture = true;\n' : 'public fixture: ' + name + '\n', { mode: 0o644 });
    }
    const theme = join(source, 'deploy/theme/milvago/login'); mkdirSync(theme, { recursive: true, mode: 0o755 });
    writeFileSync(join(theme, 'theme.properties'), 'parent=keycloak\n', { mode: 0o644 });
    writeFileSync(join(source, 'scripts/local-init.mjs'), "import { basename } from 'node:path';\nimport {\n syntheticFixture\n} from './fixture-dependency.mjs';\n", { mode: 0o644 });
    writeFileSync(join(source, 'scripts/fixture-dependency.mjs'), 'export const syntheticFixture=true;\n', { mode: 0o644 });
    check({ root, source, target, encoded: collectPublicInstallationSource(source, revision) });
  } finally { rmSync(root, { recursive: true, force: true }); }
}
function inventory(root, relative = '') {
  const result = {};
  for (const entry of readdirSync(join(root, relative), { withFileTypes: true })) {
    const name = relative ? relative + '/' + entry.name : entry.name;
    if (entry.isDirectory()) Object.assign(result, inventory(root, name));
    else result[name] = sha(readFileSync(join(root, name)));
  }
  return result;
}

test('source manifest includes the exact import closure and is canonical and deterministic', () => workspace(f => {
  const manifest = decodePublicInstallationSource(f.encoded, revision);
  assert.equal(collectPublicInstallationSource(f.source, revision), f.encoded);
  assert.equal(manifest.product, 'milvago-server');
  assert.ok(manifest.files.some(file => file.path === 'scripts/fixture-dependency.mjs'));
  assert.ok(manifest.files.some(file => file.path === 'deploy/theme/milvago/login/theme.properties'));
  assert.deepEqual(manifest.files.map(file => file.path), [...manifest.files.map(file => file.path)].sort());
  assert.ok(!manifest.files.some(file => /\.env|realm\.json/.test(file.path)));
}));

test('refresh verifies all source bytes before writes and preserves operator configuration and secrets', () => workspace(f => {
  refreshPublicInstallationSource(f.source, f.target, f.encoded, revision);
  writeFileSync(join(f.target, 'compose.yaml'), '# operator Compose preserved\n', { mode: 0o644 });
  writeFileSync(join(f.target, 'deploy/postgres-init.sh'), '# operator initialization preserved\n', { mode: 0o644 });
  writeFileSync(join(f.target, '.env'), 'SYNTHETIC_PRIVATE_VALUE=keep-existing\n', { mode: 0o600 });
  mkdirSync(join(f.target, '.local/generated'), { recursive: true, mode: 0o700 });
  writeFileSync(join(f.target, '.local/generated/realm.json'), '{"synthetic":"preserve"}', { mode: 0o600 });
  const before = inventory(f.target);
  writeFileSync(join(f.source, 'scripts/fixture-dependency.mjs'), 'export const syntheticFixture=false;\n', { mode: 0o644 });
  const next = collectPublicInstallationSource(f.source, revision);
  const result = refreshPublicInstallationSource(f.source, f.target, next, revision);
  assert.ok(result.files > 0);
  const after = inventory(f.target);
  for (const name of ['compose.yaml', 'deploy/postgres-init.sh', '.env', '.local/generated/realm.json']) assert.equal(after[name], before[name]);
  assert.notEqual(after['scripts/fixture-dependency.mjs'], before['scripts/fixture-dependency.mjs']);
  assert.deepEqual(verifyPublicInstallationSource(f.target, next, revision), result);
  const stable = inventory(f.target);
  writeFileSync(join(f.source, 'cosign.pub'), 'wrong source key\n', { mode: 0o644 });
  assert.throws(() => refreshPublicInstallationSource(f.source, f.target, next, revision));
  assert.deepEqual(inventory(f.target), stable);
}));

test('changed helper or public key bytes refuse even when preserved Compose differs intentionally', () => workspace(f => {
  refreshPublicInstallationSource(f.source, f.target, f.encoded, revision);
  for (const name of ['cosign.pub', 'scripts/local-init.mjs']) {
    const path = join(f.target, name), original = readFileSync(path);
    writeFileSync(path, 'synthetic substitution\n', { mode: 0o644 });
    assert.throws(() => verifyPublicInstallationSource(f.target, f.encoded, revision));
    writeFileSync(path, original, { mode: 0o644 });
  }
}));

test('source media, noncanonical encoding, a foreign commit and missing authority refuse', () => workspace(f => {
  for (const encoded of [undefined, [], 'image/png', f.encoded + '\n', f.encoded + '=', 'a'.repeat(87385)]) {
    assert.throws(() => decodePublicInstallationSource(encoded, revision));
  }
  assert.throws(() => decodePublicInstallationSource(f.encoded, 'b'.repeat(40)));
  const value = JSON.parse(Buffer.from(f.encoded, 'base64'));
  value.files = value.files.filter(file => file.path !== 'cosign.pub');
  assert.throws(() => decodePublicInstallationSource(Buffer.from(JSON.stringify(value) + '\n').toString('base64'), revision));
}));

test('symlinks, hardlinks, oversized sources and unresolved imports are refused', () => workspace(f => {
  const path = join(f.source, 'scripts/fixture-dependency.mjs'), original = readFileSync(path);
  rmSync(path); symlinkSync(join(f.source, 'cosign.pub'), path);
  assert.throws(() => collectPublicInstallationSource(f.source, revision));
  rmSync(path); linkSync(join(f.source, 'cosign.pub'), path);
  assert.throws(() => collectPublicInstallationSource(f.source, revision));
  rmSync(path); writeFileSync(path, 'x'.repeat(4194305));
  assert.throws(() => collectPublicInstallationSource(f.source, revision));
  writeFileSync(path, "await import('./other.mjs');\n");
  assert.throws(() => collectPublicInstallationSource(f.source, revision));
  writeFileSync(path, "await import('./' + variable);\n");
  assert.throws(() => collectPublicInstallationSource(f.source, revision));
  writeFileSync(path, original, { mode: 0o644 });
}));

test('literal dynamic imports enter the same pinned source closure before execution', () => workspace(f => {
  writeFileSync(join(f.source, 'scripts/fixture-dependency.mjs'), "await import('./dynamic-dependency.mjs');\n");
  writeFileSync(join(f.source, 'scripts/dynamic-dependency.mjs'), 'export const publicFixture=true;\n');
  const encoded = collectPublicInstallationSource(f.source, revision);
  assert.ok(decodePublicInstallationSource(encoded, revision).files.some(file => file.path === 'scripts/dynamic-dependency.mjs'));
  refreshPublicInstallationSource(f.source, f.target, encoded, revision);
  writeFileSync(join(f.target, 'scripts/dynamic-dependency.mjs'), 'changed bytes\n');
  assert.throws(() => verifyPublicInstallationSource(f.target, encoded, revision));
}));

test('a writable or symlinked managed directory cannot redirect refresh', () => workspace(f => {
  refreshPublicInstallationSource(f.source, f.target, f.encoded, revision);
  chmodSync(join(f.target, 'scripts'), 0o777);
  assert.throws(() => verifyPublicInstallationSource(f.target, f.encoded, revision));
  assert.throws(() => refreshPublicInstallationSource(f.source, f.target, f.encoded, revision));
  chmodSync(join(f.target, 'scripts'), 0o755);
  rmSync(join(f.target, 'scripts'), { recursive: true });
  symlinkSync(join(f.source, 'scripts'), join(f.target, 'scripts'));
  assert.throws(() => refreshPublicInstallationSource(f.source, f.target, f.encoded, revision));
}));

test('the independently embedded verifier runs without importing the incoming source', () => workspace(f => {
  refreshPublicInstallationSource(f.source, f.target, f.encoded, revision);
  const program = join(f.root, 'source-verifier.mjs');
  writeFileSync(program, publicInstallationSourceProgram(), { mode: 0o600 });
  assert.ok(!readFileSync(program, 'utf8').includes("import { serializeInstallationSourceManifest } from './install-source.mjs';"));
  const run = encoded => spawnSync(process.execPath, [program, 'verify', revision, encoded, f.target], { encoding: 'utf8', timeout: 5000, maxBuffer: 32768,
    env: { PATH: '/unavailable', HOME: f.root, TMPDIR: f.root } });
  const result = run(f.encoded); assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), verifyPublicInstallationSource(f.target, f.encoded, revision));
  const failed = run('image/png'); assert.notEqual(failed.status, 0); assert.equal(failed.stdout, '');
  assert.equal(failed.stderr, 'Public installation source verification failed.\n');
}));

test('bounded download selects and verifies file content without extracting unrelated archive members', () => workspace(f => {
  const prefix = join(f.root, 'milvago-server-' + revision); mkdirSync(prefix, { mode: 0o700 });
  refreshPublicInstallationSource(f.source, prefix, f.encoded, revision);
  writeFileSync(join(prefix, 'unrequested-file'), 'this must never be installed');
  const archive = join(f.root, 'fixture.tar.gz');
  const tar = spawnSync('/usr/bin/tar', ['-czf', archive, '-C', f.root, 'milvago-server-' + revision], { timeout: 5000, maxBuffer: 32768 });
  assert.equal(tar.status, 0, String(tar.stderr));
  const preload = join(f.root, 'fetch-fixture.mjs');
  writeFileSync(preload, `import {readFileSync} from 'node:fs';import assert from 'node:assert/strict';
globalThis.fetch=async(url,options)=>{assert.equal(url,'https://codeload.github.com/Milvago-AI/milvago-server/tar.gz/${revision}');assert.equal(options.redirect,'error');assert.ok(options.signal instanceof AbortSignal);return new Response(readFileSync(process.env.SYNTHETIC_ARCHIVE));};\n`);
  const run = encoded => spawnSync(process.execPath, ['--import', preload, fileURLToPath(new URL('public-install-source.mjs', import.meta.url)), 'download', revision, encoded, f.target], {
    encoding: 'utf8', timeout: 15000, maxBuffer: 32768, env: { PATH: '/unavailable', HOME: f.root, TMPDIR: f.root, SYNTHETIC_ARCHIVE: archive } });
  const result = run(f.encoded); assert.equal(result.status, 0, result.stderr);
  assert.ok(!existsSync(join(f.target, 'unrequested-file')));
  assert.deepEqual(verifyPublicInstallationSource(f.target, f.encoded, revision), JSON.parse(result.stdout));
  assert.ok(!existsSync('/scratch/milvago-source.tar.gz'));
}));
