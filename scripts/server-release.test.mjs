import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, copyFileSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { collectPublicInstallationSource, decodePublicInstallationSource, publicInstallationSourceDescriptor } from './public-install-source.mjs';
const sourceRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const sourceFiles = collectPublicInstallationSource(sourceRoot, 'a'.repeat(40));
const sourceMarkers = "SOURCE_FILES='@SOURCE_FILES@'\n@SOURCE_BOOTSTRAP_WORKERS@\ncat <<'MILVAGO_PUBLIC_SOURCE_NODE_1'\n@SOURCE_BOOTSTRAP_NODE@\nMILVAGO_PUBLIC_SOURCE_NODE_1\n";
import { releaseVersion, releaseImage, releaseBackupImage, releaseIdentityImage, backupReleaseMetadata, identityReleaseMetadata, newerVersion, renderInstaller, unpublishedWorkflowRecovery, requiresRelease } from './server-release.mjs';

test('the console build checks the Node version from its pinned image', () => {
  const dockerfile = readFileSync(join(sourceRoot, 'deploy/Dockerfile'), 'utf8');
  const stage = dockerfile.match(/^FROM node:(\d+\.\d+\.\d+)-[^@\s]+@sha256:[a-f0-9]{64} AS ui\r?\n([\s\S]*?)(?=^FROM )/m);
  assert.ok(stage, 'expected a digest-pinned Node image for the console');
  const guard = stage[2].match(/^RUN node -e 'if \(process\.versions\.node !== "(\d+\.\d+\.\d+)"\) process\.exit\(1\)'$/m);
  assert.ok(guard, 'expected a Node version check in the console stage');
  assert.equal(guard[1], stage[1]);
});

test('release versions exclude floating tags and ambiguous versions', () => {
  assert.equal(releaseVersion('1.0.0\n'),'1.0.0');
  for(const input of ['latest','1.0','v1.0.0','01.0.0','1.0.0-dev','1.0.0\n2.0.0']) assert.throws(()=>releaseVersion(input));
  assert.equal(newerVersion('1.10.0','1.9.9'),true);
  assert.equal(newerVersion('1.0.0','1.0.0'),false);
  assert.equal(newerVersion('0.9.9','1.0.0'),false);
});

test('production and development use separate packages', () => {
  const sha='a'.repeat(40);
  assert.equal(releaseImage('main','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server:1.0.0');
  assert.equal(releaseImage('dev','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server-dev:sha-'+sha);
  assert.equal(releaseBackupImage('main','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server-backup:1.0.0');
  assert.equal(releaseBackupImage('dev','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server-dev:backup-sha-'+sha);
  assert.equal(releaseIdentityImage('main','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server-identity:1.0.0');
  assert.equal(releaseIdentityImage('dev','1.0.0',sha),'ghcr.io/milvago-ai/milvago-server-dev:identity-sha-'+sha);
  for (const resolve of [releaseImage, releaseBackupImage, releaseIdentityImage]) {
    for (const revision of [sha + '\nBAD=value', [sha], 'f'.repeat(39), null]) {
      assert.throws(() => resolve('dev', '1.0.0', revision));
    }
    for (const branch of ['main\n', 'dev/feature', ['dev'], 'constructor']) {
      assert.throws(() => resolve(branch, '1.0.0', sha));
    }
    assert.throws(() => resolve('dev', '1.0.0\npackage=injected', sha));
  }
  assert.throws(()=>releaseImage('feature','1.0.0',sha));
  assert.throws(()=>releaseImage('main','1.0.0','main'));
});

test('rendered installer binds an independent identity image to the same release', () => {
  const revision = 'a'.repeat(40), digest = 'sha256:' + 'b'.repeat(64);
  const backup = backupReleaseMetadata('1.0.0', revision, 'sha256:' + 'c'.repeat(64), 'd'.repeat(64));
  const identity = { image: 'ghcr.io/milvago-ai/milvago-server-identity:1.0.0@sha256:' + 'e'.repeat(64), source_commit: revision };
  const template = "MILVAGO_RELEASE_VERSION='1.0.0'\nSOURCE_COMMIT='@SOURCE_COMMIT@'\nIMAGE='@IMAGE@'\nBACKUP_IMAGE='@BACKUP_IMAGE@'\nBACKUP_NATIVE_DIGEST='@BACKUP_NATIVE_DIGEST@'\nIDENTITY_IMAGE='@IDENTITY_IMAGE@'\n" + sourceMarkers;
  const actual = renderInstaller(template, '1.0.0', revision, digest, backup, identity, sourceFiles);
  assert.ok(actual.includes("IDENTITY_IMAGE='" + identity.image + "'"));
  assert.ok(!actual.includes('@IDENTITY_IMAGE@'));
});

test('rendering refuses missing identity, a foreign identity commit and role digest reuse', () => {
  const revision = 'a'.repeat(40), digest = 'sha256:' + 'b'.repeat(64);
  const backup = backupReleaseMetadata('1.0.0', revision, 'sha256:' + 'c'.repeat(64), 'd'.repeat(64));
  const identity = { image: 'ghcr.io/milvago-ai/milvago-server-identity:1.0.0@sha256:' + 'e'.repeat(64), source_commit: revision };
  const template = "MILVAGO_RELEASE_VERSION='1.0.0'\nSOURCE_COMMIT='@SOURCE_COMMIT@'\nIMAGE='@IMAGE@'\nBACKUP_IMAGE='@BACKUP_IMAGE@'\nBACKUP_NATIVE_DIGEST='@BACKUP_NATIVE_DIGEST@'\nIDENTITY_IMAGE='@IDENTITY_IMAGE@'\n" + sourceMarkers;
  for (const value of [undefined, { ...identity, source_commit: 'f'.repeat(40) },
    { ...identity, image: identity.image.replace('e'.repeat(64), 'b'.repeat(64)) },
    { ...identity, image: identity.image.replace('e'.repeat(64), 'c'.repeat(64)) }]) {
    assert.throws(() => renderInstaller(template, '1.0.0', revision, digest, backup, value, sourceFiles));
  }
});

test('rendering requires canonical source bytes bound to the release commit', () => {
  const revision='a'.repeat(40),digest='sha256:'+'b'.repeat(64);
  const backup=backupReleaseMetadata('1.0.0',revision,'sha256:'+'c'.repeat(64),'d'.repeat(64));
  const identity=identityReleaseMetadata('1.0.0',revision,'sha256:'+'e'.repeat(64));
  const template="MILVAGO_RELEASE_VERSION='1.0.0'\nSOURCE_COMMIT='@SOURCE_COMMIT@'\nIMAGE='@IMAGE@'\nBACKUP_IMAGE='@BACKUP_IMAGE@'\nBACKUP_NATIVE_DIGEST='@BACKUP_NATIVE_DIGEST@'\nIDENTITY_IMAGE='@IDENTITY_IMAGE@'\n"+sourceMarkers;
  for(const value of [undefined,[], 'image/png',sourceFiles+'\n',sourceFiles+'=',
    collectPublicInstallationSource(sourceRoot,'f'.repeat(40))]) {
    assert.throws(()=>renderInstaller(template,'1.0.0',revision,digest,backup,identity,value));
  }
  const rendered=renderInstaller(template,'1.0.0',revision,digest,backup,identity,sourceFiles);
  assert.ok(rendered.includes("SOURCE_FILES='"+sourceFiles+"'"));
  assert.ok(rendered.includes('public_source_worker()'));
  assert.ok(rendered.includes('"${mounts[@]}"'));
  assert.ok(!rendered.includes('@SOURCE_BOOTSTRAP_NODE@'));
});

test('publication recovery cannot reuse a published version or alter runtime assets', () => {
  const paths=['.github/workflows/ghcr.yml','scripts/server-release.mjs','scripts/server-release.test.mjs'];
  assert.equal(unpublishedWorkflowRecovery('1.1.0','1.1.0',false,paths),true);
  assert.equal(unpublishedWorkflowRecovery('1.1.0','1.1.0',true,paths),false);
  assert.equal(unpublishedWorkflowRecovery('1.0.9','1.1.0',false,paths),false);
  assert.equal(unpublishedWorkflowRecovery('1.1.0','1.1.0',false,[]),false);
  for(const path of ['install-private.sh','VERSION','deploy/Dockerfile','server/internal/app/auth.go','console/src/main.tsx']) {
    assert.equal(unpublishedWorkflowRecovery('1.1.0','1.1.0',false,[...paths,path]),false);
  }
});

test('generated installers bind a version to a source commit and digest', () => {
  const template="MILVAGO_RELEASE_VERSION='1.0.0'\nSOURCE_COMMIT='@SOURCE_COMMIT@'\nIMAGE='@IMAGE@'\nBACKUP_IMAGE='@BACKUP_IMAGE@'\nBACKUP_NATIVE_DIGEST='@BACKUP_NATIVE_DIGEST@'\nIDENTITY_IMAGE='@IDENTITY_IMAGE@'\n" + sourceMarkers;
  const sha='a'.repeat(40),digest='sha256:'+'b'.repeat(64);
  const backup=backupReleaseMetadata('1.0.0',sha,'sha256:'+'c'.repeat(64),'d'.repeat(64));
  const identity=identityReleaseMetadata('1.0.0',sha,'sha256:'+'e'.repeat(64));
  const rendered=renderInstaller(template,'1.0.0',sha,digest,backup,identity,sourceFiles);
  assert.ok(rendered.includes(`SOURCE_COMMIT='${sha}'`));
  assert.ok(rendered.includes(`IMAGE='ghcr.io/milvago-ai/milvago-server:1.0.0@${digest}'`));
  assert.ok(rendered.includes(`BACKUP_IMAGE='${backup.image}'`));
  assert.ok(rendered.includes(`BACKUP_NATIVE_DIGEST='${backup.native_digest}'`));
  assert.throws(()=>renderInstaller(template,'1.1.0',sha,digest,backup,identity,sourceFiles));
  assert.throws(()=>renderInstaller(template,'1.0.0',sha,'latest',backup,identity,sourceFiles));
  for(const marker of ['@IMAGE@','@BACKUP_IMAGE@','@BACKUP_NATIVE_DIGEST@','@IDENTITY_IMAGE@','@SOURCE_FILES@','@SOURCE_BOOTSTRAP_NODE@','@SOURCE_BOOTSTRAP_WORKERS@']) {
    assert.throws(()=>renderInstaller(template+marker,'1.0.0',sha,digest,backup,identity,sourceFiles));
  }
  assert.throws(()=>renderInstaller(template,'1.0.0',sha,digest));
  assert.throws(()=>renderInstaller(template,'1.0.0',sha,digest,{...backup,source_commit:'e'.repeat(40)},identity,sourceFiles));
});

test('documentation and publication checks do not replace an immutable runtime release', () => {
  const documentation=['README.md','INSTALL.md'];
  assert.equal(requiresRelease(documentation),false);
  assert.equal(requiresRelease([...documentation,'.github/workflows/ci.yml','scripts/server-release.mjs','scripts/server-release.test.mjs']),false);
  assert.equal(requiresRelease([]),false);
  for(const path of ['VERSION','install-private.sh','deploy/Dockerfile','.github/workflows/ghcr.yml','compose.yaml','licenses/NOTICE','server/internal/app/auth.go','console/src/main.tsx','README.md.bak','unknown']) {
    assert.equal(requiresRelease([...documentation,path]),true);
  }
});

function workspace(check) {
  const root = mkdtempSync(join(tmpdir(), 'milvago-release-'));
  try {
    mkdirSync(join(root, 'scripts'));
    const files = new Set(['scripts/server-release.mjs', 'scripts/backup-release.mjs', 'scripts/public-install-source.mjs',
      'scripts/install-source.mjs', 'scripts/public-install-source-workers.sh', ...decodePublicInstallationSource(sourceFiles, 'a'.repeat(40)).files.map(file => file.path)]);
    for (const name of files) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      copyFileSync(join(sourceRoot, name), join(root, name));
    }
    copyFileSync(new URL('../VERSION', import.meta.url), join(root, 'VERSION'));
    copyFileSync(new URL('../install-private.sh', import.meta.url), join(root, 'install-private.sh'));
    const invoke = (command, extra = {}, preload) => spawnSync(process.execPath,
      [...(preload ? ['--import', pathToFileURL(preload).href] : []), 'scripts/server-release.mjs', command], { cwd: root, encoding: 'utf8',
        timeout: 5000, maxBuffer: 32768, env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root,
          GITHUB_SHA: 'a'.repeat(40), IMAGE_DIGEST: 'sha256:' + 'b'.repeat(64), ...extra } });
    check(root, invoke);
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('the real release renderer requires backup identity before writing assets and binds their checksums', () => workspace((root, invoke) => {
  const failed = invoke('render');
  assert.notEqual(failed.status, 0);
  assert.equal(existsSync(join(root, 'release')), false);
  const missingIdentity = invoke('render', { BACKUP_IMAGE_DIGEST: 'sha256:' + 'c'.repeat(64), BACKUP_NATIVE_DIGEST: 'd'.repeat(64) });
  assert.notEqual(missingIdentity.status, 0);
  assert.equal(existsSync(join(root, 'release')), false);
  const result = invoke('render', { BACKUP_IMAGE_DIGEST: 'sha256:' + 'c'.repeat(64), BACKUP_NATIVE_DIGEST: 'd'.repeat(64), IDENTITY_IMAGE_DIGEST: 'sha256:' + 'e'.repeat(64) });
  assert.equal(result.status, 0, result.stderr);
  const version = readFileSync(join(root, 'VERSION'), 'utf8').trim();
  const release = JSON.parse(readFileSync(join(root, 'release/release.json'), 'utf8'));
  assert.deepEqual(release.backup, backupReleaseMetadata(version, 'a'.repeat(40), 'sha256:' + 'c'.repeat(64), 'd'.repeat(64)));
  assert.deepEqual(release.identity, identityReleaseMetadata(version, 'a'.repeat(40), 'sha256:' + 'e'.repeat(64)));
  assert.deepEqual(release.source, publicInstallationSourceDescriptor(sourceFiles, 'a'.repeat(40)));
  const text = readFileSync(join(root, 'release/install-private.sh'), 'utf8');
  assert.ok(text.includes("BACKUP_IMAGE='" + release.backup.image + "'"));
  assert.ok(text.includes("BACKUP_NATIVE_DIGEST='" + release.backup.native_digest + "'"));
  assert.ok(text.includes("IDENTITY_IMAGE='" + release.identity.image + "'"));
  const checksums = readFileSync(join(root, 'release/SHA256SUMS'), 'utf8');
  for (const name of ['install-private.sh', 'release.json']) {
    assert.ok(checksums.includes(createHash('sha256').update(readFileSync(join(root, 'release', name))).digest('hex') + '  ' + name + '\n'));
  }
  const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/usr/bin/bash';
  const syntax = spawnSync(bash, ['-n', join(root, 'release/install-private.sh')], { encoding: 'utf8', timeout: 5000 });
  assert.equal(syntax.status, 0, syntax.stderr);
}));

test('registry metadata resolves three private tags and emits nothing on incomplete lookups', () => workspace((root, invoke) => {
  const mock = join(root, 'mock-registry.mjs');
  writeFileSync(mock, `
import assert from 'node:assert/strict';
let tokens = 0;
globalThis.fetch = async (url, options) => {
  assert.equal(options.redirect, 'error');
  assert.ok(options.signal instanceof AbortSignal);
  assert.ok(url.startsWith('https://ghcr.io/'));
  assert.doesNotMatch(url, /milvago-server-(?:backup|identity)-dev/);
  if (url.includes('/token?')) {
    assert.equal(url, 'https://ghcr.io/token?service=ghcr.io&scope=repository:milvago-ai/milvago-server-dev:pull');
    assert.ok(options.headers.Authorization.startsWith('Basic '));
    tokens++;
    if (tokens === 2 && process.env.MODE === 'bad-token') return new Response('synthetic-registry-credential-never-echo');
    if (tokens === 2 && process.env.MODE === 'huge-token') return Response.json({token:'x'.repeat(16385)});
    return Response.json({token:'synthetic-registry-bearer-never-echo'});
  }
  assert.ok(url.startsWith('https://ghcr.io/v2/milvago-ai/milvago-server-dev/manifests/'));
  assert.ok(url.endsWith('sha-' + 'a'.repeat(40)));
  assert.equal(options.headers.Authorization,'Bearer synthetic-registry-bearer-never-echo');
  if (url.includes('/manifests/backup-sha-')) {
    if (process.env.MODE === 'duplicate') return new Response('', {status:200,headers:{'docker-content-digest':'sha256:'+'b'.repeat(64)}});
    if (process.env.MODE === 'bad-digest') return new Response('', {status:200,headers:{'docker-content-digest':'latest'}});
    if (process.env.MODE === 'denied') return new Response('', {status:403});
    return new Response('', {status:404});
  }
  if (url.includes('/manifests/identity-sha-')) {
    if (process.env.MODE === 'identity-denied') return new Response('', {status:403});
    return new Response('', {status:200,headers:{'docker-content-digest':'sha256:'+'e'.repeat(64)}});
  }
  assert.ok(url.includes('/manifests/sha-'));
  return new Response('', {status:200,headers:{'docker-content-digest':'sha256:'+'b'.repeat(64)}});
};
`);
  for (const mode of ['success', 'duplicate', 'bad-digest', 'denied', 'bad-token', 'huge-token', 'identity-denied']) {
    const output = join(root, 'metadata-' + mode);
    writeFileSync(output, '');
    const result = invoke('metadata', { MODE: mode, GITHUB_REF_NAME: 'dev', GITHUB_OUTPUT: output,
      GITHUB_ACTOR: 'synthetic-actor', GH_TOKEN: 'synthetic-registry-credential-never-echo' }, mock);
    assert.equal(result.status === 0, mode === 'success', result.stderr);
    const values = readFileSync(output, 'utf8');
    for (const secret of ['synthetic-registry-credential-never-echo', 'synthetic-registry-bearer-never-echo']) {
      assert.ok(!(result.stdout + result.stderr + values).includes(secret));
    }
    if (mode === 'success') {
      const outputs = Object.fromEntries(values.trim().split('\n').map(line => line.split('=')));
      for (const prefix of ['', 'backup_', 'identity_']) {
        assert.equal(outputs[prefix + 'package'], 'milvago-server-dev');
        assert.ok(outputs[prefix + 'image'].startsWith('ghcr.io/milvago-ai/milvago-server-dev:'));
      }
      assert.ok(values.includes('backup_existing=\n'));
      assert.ok(values.includes('backup_image=ghcr.io/milvago-ai/milvago-server-dev:backup-sha-' + 'a'.repeat(40) + '\n'));
      assert.equal(outputs.existing, outputs.image + '@sha256:' + 'b'.repeat(64));
      assert.ok(values.includes('identity_image=ghcr.io/milvago-ai/milvago-server-dev:identity-sha-' + 'a'.repeat(40) + '\n'));
      assert.ok(values.includes('identity_existing=ghcr.io/milvago-ai/milvago-server-dev:identity-sha-' + 'a'.repeat(40) + '@sha256:' + 'e'.repeat(64) + '\n'));
    } else assert.equal(values, '');
  }
}));
