import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { validateBackupRelease, validateIdentityRelease } from './backup-release.mjs';
import { collectPublicInstallationSource, publicInstallationSourceDescriptor,
  publicInstallationSourceProgram, publicInstallationSourceWorkers } from './public-install-source.mjs';

export function releaseVersion(value) {
  const version = value.trim();
  if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(version)) throw new Error('VERSION must contain an exact X.Y.Z version.');
  return version;
}

// Keep the checked package and the registry destination together. The former
// backup-dev and identity-dev packages are public and cannot receive dev builds.
function releaseTarget(branch, version, revision, suffix = '') {
  const validated = releaseVersion(version);
  if (typeof revision !== 'string' || !/^[a-f0-9]{40}$/.test(revision)) throw new Error('Expected a full source commit.');
  if (branch !== 'main' && branch !== 'dev') throw new Error('Images can only be published from dev or main.');
  const name = branch === 'main' ? 'milvago-server' + suffix : 'milvago-server-dev';
  const prefix = suffix ? suffix.slice(1) + '-' : '';
  const tag = branch === 'main' ? validated : prefix + 'sha-' + revision;
  return { name, image: `ghcr.io/milvago-ai/${name}:${tag}` };
}

export function releaseImage(branch, version, revision) {
  return releaseTarget(branch, version, revision).image;
}

export function releaseBackupImage(branch, version, revision) {
  return releaseTarget(branch, version, revision, '-backup').image;
}

export function releaseIdentityImage(branch, version, revision) {
  return releaseTarget(branch, version, revision, '-identity').image;
}

export function identityReleaseMetadata(version, revision, imageDigest) {
  return validateIdentityRelease({ image: releaseIdentityImage('main', version, revision) + '@' + imageDigest,
    source_commit: revision },
  { repository: 'ghcr.io/milvago-ai/milvago-server-identity', tag: releaseVersion(version), source_commit: revision });
}

export function backupReleaseMetadata(version, revision, imageDigest, nativeDigest) {
  return validateBackupRelease({ image: releaseBackupImage('main', version, revision) + '@' + imageDigest,
    native_digest: nativeDigest, source_commit: revision },
  { repository: 'ghcr.io/milvago-ai/milvago-server-backup', tag: releaseVersion(version), source_commit: revision });
}

export function newerVersion(next, previous) {
  const a = releaseVersion(next).split('.').map(BigInt);
  const b = releaseVersion(previous).split('.').map(BigInt);
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] > b[i]; }
  return false;
}

export function unpublishedWorkflowRecovery(next, previous, tagged, paths) {
  // Repair publication tooling before the first immutable release, without changing its runtime.
  const allowed = new Set(['.github/workflows/ghcr.yml', 'scripts/server-release.mjs', 'scripts/server-release.test.mjs']);
  return next === previous && !tagged && paths.length > 0 && paths.every(path => allowed.has(path));
}

export function requiresRelease(paths) {
  // These files do not enter the runtime image or the published installer.
  const publicationOnly = new Set(['README.md', 'INSTALL.md', '.github/workflows/ci.yml', 'scripts/server-release.mjs', 'scripts/server-release.test.mjs']);
  return paths.some(path => !publicationOnly.has(path));
}

export function renderInstaller(template, version, revision, digest, backup, identity, sourceFiles) {
  const image = releaseImage('main', version, revision);
  if (!/^sha256:[a-f0-9]{64}$/.test(digest)) throw new Error('Expected an immutable image digest.');
  if (!template.includes(`MILVAGO_RELEASE_VERSION='${version}'`)) throw new Error('Installer and VERSION disagree.');
  backup = validateBackupRelease(backup, { repository: 'ghcr.io/milvago-ai/milvago-server-backup',
    tag: releaseVersion(version), source_commit: revision });
  identity = validateIdentityRelease(identity, { repository: 'ghcr.io/milvago-ai/milvago-server-identity',
    tag: releaseVersion(version), source_commit: revision });
  if (new Set([digest, backup.image.split('@')[1], identity.image.split('@')[1]]).size !== 3) {
    throw new Error('Application, backup and identity require independent image digests.');
  }
  publicInstallationSourceDescriptor(sourceFiles, revision);
  for (const marker of ['@SOURCE_COMMIT@', '@IMAGE@', '@BACKUP_IMAGE@', '@BACKUP_NATIVE_DIGEST@', '@IDENTITY_IMAGE@',
    '@SOURCE_FILES@', '@SOURCE_BOOTSTRAP_NODE@', '@SOURCE_BOOTSTRAP_WORKERS@']) {
    if (template.split(marker).length !== 2) throw new Error('Expected one installer marker: ' + marker);
  }
  const program = publicInstallationSourceProgram();
  if (program.split('\n').includes('MILVAGO_PUBLIC_SOURCE_NODE_1')) throw new Error('Invalid source verifier delimiter.');
  return template.replace('@SOURCE_COMMIT@', revision).replace('@IMAGE@', image + '@' + digest)
    .replace('@BACKUP_IMAGE@', backup.image).replace('@BACKUP_NATIVE_DIGEST@', backup.native_digest)
    .replace('@IDENTITY_IMAGE@', identity.image).replace('@SOURCE_FILES@', sourceFiles)
    .replace('@SOURCE_BOOTSTRAP_NODE@', () => program)
    .replace('@SOURCE_BOOTSTRAP_WORKERS@', () => publicInstallationSourceWorkers());
}

// Release checks execute the system Git installation without searching PATH.
const gitExecutable = process.platform === 'win32' ? 'C:/Program Files/Git/cmd/git.exe' : '/usr/bin/git';
const git = (...args) => execFileSync(gitExecutable, args, { encoding:'utf8', stdio:['ignore','pipe','pipe'] }).trim();

function releaseRequired() {
  let base;
  if (process.env.GITHUB_BASE_REF === 'main') base = 'origin/main';
  else if (process.env.GITHUB_EVENT_PATH) {
    const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH,'utf8'));
    if (/^[a-f0-9]{40}$/.test(event.before) && event.before !== '0'.repeat(40)) base = event.before;
  }
  // An unknown baseline must never suppress a release or its version checks.
  if (!base) return true;
  return requiresRelease(git('diff','--name-only','--no-renames',base,'HEAD').split('\n').filter(Boolean));
}

function check() {
  const version = releaseVersion(readFileSync('VERSION','utf8'));
  renderInstaller(readFileSync('install-private.sh','utf8'), version, 'a'.repeat(40), 'sha256:'+'b'.repeat(64),
    backupReleaseMetadata(version, 'a'.repeat(40), 'sha256:'+'c'.repeat(64), 'd'.repeat(64)),
    identityReleaseMetadata(version, 'a'.repeat(40), 'sha256:'+'e'.repeat(64)),
    collectPublicInstallationSource(resolve('.'), 'a'.repeat(40)));
  if (!releaseRequired()) {
    console.log('Publication-only change: retain the existing immutable release.');
    return;
  }
  const production = process.env.GITHUB_REF === 'refs/heads/main';
  if (production || process.env.GITHUB_BASE_REF === 'main') {
    const base = production ? 'HEAD^1' : 'origin/main';
    // The first versioned release has no VERSION in its parent.
    if (git('ls-tree','--name-only',base).split('\n').includes('VERSION')) {
      const previous = releaseVersion(git('show',`${base}:VERSION`));
      const tagged = Boolean(git('tag','--list',`v${version}`));
      const paths = git('diff','--name-only',base,'HEAD').split('\n').filter(Boolean);
      if (!newerVersion(version, previous) && !unpublishedWorkflowRecovery(version, previous, tagged, paths)) throw new Error('A merge to main requires a new server version.');
    }
    if (git('tag','--list',`v${version}`) && git('rev-list','-n','1',`v${version}`) !== git('rev-parse','HEAD')) throw new Error('This release version already belongs to another commit.');
  }
  console.log('Release policy passed for ' + version);
}

async function registryToken(response) {
  let reader;
  try {
    reader = response.body.getReader();
    const chunks = [];
    let length = 0;
    while (true) {
      const item = await reader.read();
      if (item.done) break;
      length += item.value.length;
      if (length > 16384) throw new Error();
      chunks.push(item.value);
    }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length)));
    if (typeof value?.token !== 'string' || !value.token || value.token.length > 8192
        || !/^[A-Za-z0-9._~+/-]+=*$/.test(value.token)) throw new Error();
    return value.token;
  } catch { throw new Error('Registry authorization response is invalid.'); }
  finally { try { await reader?.cancel(); } catch { /* No response diagnostics or credentials in errors. */ } }
}

async function metadata() {
  const version = releaseVersion(readFileSync('VERSION','utf8'));
  const branch = process.env.GITHUB_REF_NAME;
  const { image, name: pkg } = releaseTarget(branch, version, process.env.GITHUB_SHA);
  const { image: backupImage, name: backupPackage } = releaseTarget(branch, version, process.env.GITHUB_SHA, '-backup');
  const { image: identityImage, name: identityPackage } = releaseTarget(branch, version, process.env.GITHUB_SHA, '-identity');
  const values = {version,image,package:pkg,production:String(branch==='main'),backup_image:backupImage,backup_package:backupPackage,
    identity_image:identityImage,identity_package:identityPackage};
  const existingDigests = new Set();
  for (const item of [{image,package:pkg,key:'existing'},{image:backupImage,package:backupPackage,key:'backup_existing'},
    {image:identityImage,package:identityPackage,key:'identity_existing'}]) {
  const repository = `milvago-ai/${item.package}`;
  if (!item.image.startsWith('ghcr.io/' + repository + ':')) throw new Error('Image and package disagree.');
  const auth = await fetch(`https://ghcr.io/token?service=ghcr.io&scope=repository:${repository}:pull`, {
    headers:{Authorization:'Basic '+Buffer.from(`${process.env.GITHUB_ACTOR}:${process.env.GH_TOKEN}`).toString('base64')},redirect:'error',signal:AbortSignal.timeout(30000),
  });
  if (!auth.ok) throw new Error('Registry authorization failed: HTTP '+auth.status);
  const token = await registryToken(auth);
  const manifest = await fetch(`https://ghcr.io/v2/${repository}/manifests/${item.image.split(':').at(-1)}`, {
    headers:{Authorization:'Bearer '+token,Accept:'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'},redirect:'error',signal:AbortSignal.timeout(30000),
  });
  try { await manifest.body?.cancel(); } catch { throw new Error('Registry manifest response is invalid.'); }
  if (manifest.status === 404) values[item.key] = '';
  else if (manifest.ok) {
    const digest = manifest.headers.get('docker-content-digest');
    if (!/^sha256:[a-f0-9]{64}$/.test(digest)) throw new Error('Registry returned an invalid digest.');
    if (existingDigests.has(digest)) throw new Error('Image roles must have distinct digests.');
    existingDigests.add(digest);
    values[item.key] = item.image+'@'+digest;
  } else throw new Error('Cannot determine whether the immutable tag exists: HTTP '+manifest.status);
  }
  appendFileSync(process.env.GITHUB_OUTPUT,Object.entries(values).map(([k,v])=>`${k}=${v}\n`).join(''));
}

function render() {
  const version = releaseVersion(readFileSync('VERSION','utf8'));
  const revision = process.env.GITHUB_SHA;
  const digest = process.env.IMAGE_DIGEST;
  const backup = backupReleaseMetadata(version, revision, process.env.BACKUP_IMAGE_DIGEST, process.env.BACKUP_NATIVE_DIGEST);
  const identity = identityReleaseMetadata(version, revision, process.env.IDENTITY_IMAGE_DIGEST);
  const sourceFiles = collectPublicInstallationSource(resolve('.'), revision);
  const source = publicInstallationSourceDescriptor(sourceFiles, revision);
  const installer = renderInstaller(readFileSync('install-private.sh','utf8'),version,revision,digest,backup,identity,sourceFiles);
  mkdirSync('release',{recursive:true});
  writeFileSync('release/install-private.sh',installer,{mode:0o755});
  writeFileSync('release/release.json',JSON.stringify({version,source_commit:revision,image:releaseImage('main',version,revision)+'@'+digest,backup,identity,source},null,2)+'\n');
  const sums = ['install-private.sh','release.json'].map(name=>createHash('sha256').update(readFileSync('release/'+name)).digest('hex')+'  '+name+'\n').join('');
  writeFileSync('release/SHA256SUMS',sums);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const command = process.argv[2];
  if (command === 'check') check();
  else if (command === 'scope') appendFileSync(process.env.GITHUB_OUTPUT,`release_required=${releaseRequired()}\n`);
  else if (command === 'metadata') await metadata();
  else if (command === 'render') render();
  else throw new Error('Expected check, scope, metadata or render.');
}
