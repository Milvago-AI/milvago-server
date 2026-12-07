import { createHash as publicSourceHash, randomBytes as publicSourceRandom } from 'node:crypto';
import { constants as publicSourceConstants, openSync as publicSourceOpen, closeSync as publicSourceClose,
  fstatSync as publicSourceStat, readSync as publicSourceRead, readFileSync as publicSourceReadFile,
  lstatSync as publicSourceLstat, readdirSync as publicSourceReadDir, realpathSync as publicSourceReal,
  mkdirSync as publicSourceMkdir, writeFileSync as publicSourceWrite, renameSync as publicSourceRename,
  unlinkSync as publicSourceUnlink, fsyncSync as publicSourceSync } from 'node:fs';
import { join as publicSourceJoin, dirname as publicSourceParent, resolve as publicSourceResolve } from 'node:path';
import { spawnSync as publicSourceSpawn } from 'node:child_process';
import { pathToFileURL as publicSourceURL } from 'node:url';
import { serializeInstallationSourceManifest } from './install-source.mjs';

const publicSourceFail = () => { throw new Error('Public installation source verification failed.'); };
const publicSourceSHA = bytes => publicSourceHash('sha256').update(bytes).digest('hex');
export const publicInstallationSourceSeeds = Object.freeze([
  'compose.yaml', 'compose.compact.yaml', 'compose.backup.yaml', 'compose.historical.yaml', 'cosign.pub',
  'deploy/postgres-init.sh', 'deploy/identity-postgres-init.sh', 'deploy/postgres-projector.sql', 'deploy/postgres-native-support.sql',
  'deploy/postgres-operations.sql',
  'deploy/postgres-backup-auth-prepare.sh', 'deploy/postgres-backup-auth-preflight.sql', 'deploy/postgres-backup-auth-check.sql',
  'deploy/postgres-backup-hba.conf', 'deploy/postgres-backup-ident.conf', 'deploy/postgres-backup-role.sql',
  'scripts/local-init.mjs', 'scripts/identity-install-input.mjs', 'scripts/backup-install-input.mjs', 'scripts/backup-install-state.mjs',
  'scripts/backup-install.sh', 'scripts/backup-install-workers.sh', 'scripts/identity-install.sh',
  'scripts/postgres-native-install.sh', 'scripts/postgres-native-admission.mjs',
]);
const publicSourcePreserved = new Set(['compose.yaml', 'deploy/postgres-init.sh']);
function publicSourcePath(name) {
  return typeof name === 'string' && name.length <= 1024 && name.split('/').length <= 12
    && name.split('/').every(part => /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(part) && part !== '.' && part !== '..')
    && !/\.(?:key|pem|p12|pfx)$/i.test(name);
}
function publicSourceIdentity(stat) {
  return ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'].map(key => String(stat[key])).join(':');
}
function publicSourceRoot(directory, protectedWrite = false) {
  if (typeof directory !== 'string' || publicSourceResolve(directory) !== directory || publicSourceParent(directory) === directory
    || publicSourceReal(directory) !== directory || /[\0\r\n,]/.test(directory)) publicSourceFail();
  for (let path = directory;; path = publicSourceParent(path)) {
    const stat = publicSourceLstat(path, { bigint: true });
    if (!stat.isDirectory() || stat.isSymbolicLink()) publicSourceFail();
    if (protectedWrite && process.platform !== 'win32'
      && (stat.uid !== 0n && stat.uid !== BigInt(process.getuid())
        || (stat.mode & 0o022n) !== 0n && (path === directory || (stat.mode & 0o1000n) === 0n))) publicSourceFail();
    if (path === publicSourceParent(path)) break;
  }
}
function publicSourceFile(directory, name, protectedRead = false) {
  if (!publicSourcePath(name)) publicSourceFail();
  let parent = directory;
  for (const part of name.split('/').slice(0, -1)) {
    parent = publicSourceJoin(parent, part);
    const stat = publicSourceLstat(parent);
    if (!stat.isDirectory() || stat.isSymbolicLink()) publicSourceFail();
    if (protectedRead) publicSourceRoot(parent, true);
  }
  const path = publicSourceJoin(directory, name);
  const fd = publicSourceOpen(path, publicSourceConstants.O_RDONLY | publicSourceConstants.O_NOFOLLOW | publicSourceConstants.O_NONBLOCK);
  try {
    const before = publicSourceStat(fd, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 0n || before.size > 4194304n) publicSourceFail();
    if (protectedRead && process.platform !== 'win32'
      && (before.uid !== 0n && before.uid !== BigInt(process.getuid()) || (before.mode & 0o022n) !== 0n)) publicSourceFail();
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) { const count = publicSourceRead(fd, bytes, offset, bytes.length - offset, offset); if (!count) publicSourceFail(); offset += count; }
    if (publicSourceRead(fd, Buffer.alloc(1), 0, 1, offset) || publicSourceIdentity(before) !== publicSourceIdentity(publicSourceStat(fd, { bigint: true }))) publicSourceFail();
    return bytes;
  } finally { publicSourceClose(fd); }
}

export function collectPublicInstallationSource(directory, sourceCommit) {
  publicSourceRoot(directory);
  const names = new Set(publicInstallationSourceSeeds), pending = [...names];
  const theme = 'deploy/theme/milvago';
  function walk(relative, depth) {
    if (depth > 12 || names.size > 256) publicSourceFail();
    const entries = publicSourceReadDir(publicSourceJoin(directory, relative), { withFileTypes: true });
    for (const entry of entries) {
      const name = relative + '/' + entry.name;
      if (!publicSourcePath(name) || entry.isSymbolicLink()) publicSourceFail();
      if (entry.isDirectory()) walk(name, depth + 1);
      else if (entry.isFile()) { names.add(name); pending.push(name); }
      else publicSourceFail();
    }
  }
  publicSourceRoot(publicSourceJoin(directory, theme)); walk(theme, 0);
  const entries = new Map(); let total = 0;
  while (pending.length) {
    const name = pending.pop();
    if (entries.has(name)) continue;
    if (names.size > 256) publicSourceFail();
    const bytes = publicSourceFile(directory, name); total += bytes.length;
    if (total > 16777216) publicSourceFail();
    entries.set(name, { path: name, bytes: bytes.length, sha256: publicSourceSHA(bytes) });
    if (name.endsWith('.mjs')) {
      const code = bytes.toString('utf8');
      const dynamic = [...code.matchAll(/\bimport\s*\(\s*(['"])\.\/([a-z0-9-]+\.mjs)\1\s*\)/g)];
      if ([...code.matchAll(/\bimport\s*\(/g)].length !== dynamic.length) publicSourceFail();
      const imports = [...code.matchAll(/^(?:import|export)[^;]*?from ['"]\.\/([^'"\r\n]+)['"];?[ \t]*$/gm)].map(match => match[1]);
      imports.push(...dynamic.map(match => match[2]));
      for (const dependency of imports) {
        const imported = 'scripts/' + dependency;
        if (!/^[a-z0-9-]+\.mjs$/.test(dependency)) publicSourceFail();
        if (!names.has(imported)) { names.add(imported); pending.push(imported); }
      }
    }
  }
  const manifest = { schema: 1, kind: 'milvago.installation-source', product: 'milvago-server', sourceCommit,
    files: [...entries.values()].sort((a, b) => a.path < b.path ? -1 : 1) };
  const bytes = serializeInstallationSourceManifest(manifest);
  if (bytes.length > 65536) publicSourceFail();
  return bytes.toString('base64');
}

export function decodePublicInstallationSource(encoded, sourceCommit) {
  if (typeof encoded !== 'string' || !encoded || encoded.length > 87384 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) publicSourceFail();
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length > 65536 || bytes.toString('base64') !== encoded) publicSourceFail();
  const manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!bytes.equals(serializeInstallationSourceManifest(manifest)) || manifest.product !== 'milvago-server'
    || manifest.sourceCommit !== sourceCommit || publicInstallationSourceSeeds.some(name => !manifest.files.some(file => file.path === name))) publicSourceFail();
  return manifest;
}

export function publicInstallationSourceDescriptor(encoded, sourceCommit) {
  const manifest = decodePublicInstallationSource(encoded, sourceCommit);
  return Object.freeze({ source_commit: sourceCommit,
    manifest_sha256: publicSourceSHA(Buffer.from(encoded, 'base64')), files: manifest.files.length });
}

export function verifyPublicInstallationSource(directory, encoded, sourceCommit) {
  const manifest = decodePublicInstallationSource(encoded, sourceCommit);
  publicSourceRoot(directory, true);
  for (const file of manifest.files) {
    const bytes = publicSourceFile(directory, file.path, true);
    if (!publicSourcePreserved.has(file.path) && (bytes.length !== file.bytes || publicSourceSHA(bytes) !== file.sha256)) publicSourceFail();
  }
  return { files: manifest.files.length, sha256: publicSourceSHA(Buffer.from(encoded, 'base64')) };
}

export function refreshPublicInstallationSource(incoming, directory, encoded, sourceCommit) {
  const manifest = decodePublicInstallationSource(encoded, sourceCommit);
  publicSourceRoot(incoming, true); publicSourceRoot(directory, true);
  const files = new Map();
  for (const file of manifest.files) {
    const bytes = publicSourceFile(incoming, file.path, true);
    if (bytes.length !== file.bytes || publicSourceSHA(bytes) !== file.sha256) publicSourceFail();
    files.set(file.path, bytes);
  }
  for (const [name, bytes] of files) {
    const target = publicSourceJoin(directory, name);
    let exists = false;
    try { publicSourceFile(directory, name, true); exists = true; } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (exists && publicSourcePreserved.has(name)) continue;
    let parent = directory;
    for (const part of name.split('/').slice(0, -1)) {
      parent = publicSourceJoin(parent, part);
      try { publicSourceMkdir(parent, { mode: 0o755 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      publicSourceRoot(parent, true);
    }
    const temporary = publicSourceJoin(parent, '.milvago-source-' + publicSourceRandom(16).toString('hex'));
    try {
      publicSourceWrite(temporary, bytes, { mode: 0o644, flag: 'wx' });
      const fd = publicSourceOpen(temporary, publicSourceConstants.O_RDONLY | publicSourceConstants.O_NOFOLLOW);
      try { publicSourceSync(fd); } finally { publicSourceClose(fd); }
      publicSourceRename(temporary, target);
      const dir = publicSourceOpen(parent, publicSourceConstants.O_RDONLY | publicSourceConstants.O_DIRECTORY | publicSourceConstants.O_NOFOLLOW);
      try { publicSourceSync(dir); } finally { publicSourceClose(dir); }
    } finally { try { publicSourceUnlink(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; } }
  }
  return verifyPublicInstallationSource(directory, encoded, sourceCommit);
}

async function publicSourceDownload(directory, encoded, sourceCommit) {
  const manifest = decodePublicInstallationSource(encoded, sourceCommit);
  publicSourceRoot(directory, true);
  if (publicSourceReadDir(directory).length) publicSourceFail();
  const response = await fetch('https://codeload.github.com/Milvago-AI/milvago-server/tar.gz/' + sourceCommit,
    { redirect: 'error', signal: AbortSignal.timeout(60000) });
  if (!response.ok || !response.body) publicSourceFail();
  const reader = response.body.getReader(), parts = []; let total = 0;
  try { for (;;) { const next = await reader.read(); if (next.done) break; total += next.value.length;
    if (total > 33554432) publicSourceFail(); parts.push(next.value); } } finally { await reader.cancel(); }
  const archive = '/scratch/milvago-source.tar.gz';
  publicSourceWrite(archive, Buffer.concat(parts, total), { mode: 0o600, flag: 'wx' });
  try {
    for (const file of manifest.files) {
      const result = publicSourceSpawn('/usr/bin/tar', ['-xOzf', archive, '--', 'milvago-server-' + sourceCommit + '/' + file.path],
        { env: { PATH: '/usr/bin:/bin', HOME: '/scratch', TMPDIR: '/scratch', LC_ALL: 'C' }, timeout: 10000, maxBuffer: file.bytes + 1,
          stdio: ['ignore', 'pipe', 'pipe'] });
      if (result.error || result.status !== 0 || result.signal || result.stdout.length !== file.bytes || publicSourceSHA(result.stdout) !== file.sha256) publicSourceFail();
      const path = publicSourceJoin(directory, file.path);
      publicSourceMkdir(publicSourceParent(path), { recursive: true, mode: 0o755 });
      publicSourceWrite(path, result.stdout, { mode: 0o644, flag: 'wx' });
    }
    return verifyPublicInstallationSource(directory, encoded, sourceCommit);
  } finally { publicSourceUnlink(archive); }
}

export function publicInstallationSourceProgram() {
  const verifier = publicSourceReadFile(new URL('./install-source.mjs', import.meta.url), 'utf8');
  const self = publicSourceReadFile(new URL('./public-install-source.mjs', import.meta.url), 'utf8');
  const dependency = ["import { serializeInstallationSourceManifest }", "from './install-source.mjs';"].join(' ');
  if (self.split(dependency).length !== 2) publicSourceFail();
  return verifier + '\n' + self.replace(dependency, '');
}

export function publicInstallationSourceWorkers() {
  return ['backup-install.sh', 'backup-install-workers.sh', 'public-install-source-workers.sh']
    .map(name => publicSourceReadFile(new URL(name, import.meta.url), 'utf8')).join('\n');
}

async function publicSourceMain() {
  const [operation, sourceCommit, encoded, directory, target] = process.argv.slice(2);
  if (process.platform !== 'linux' || !['download', 'verify', 'refresh'].includes(operation)
    || process.argv.length !== (operation === 'refresh' ? 7 : 6)) publicSourceFail();
  const result = operation === 'download' ? await publicSourceDownload(directory, encoded, sourceCommit)
    : operation === 'refresh' ? refreshPublicInstallationSource(directory, target, encoded, sourceCommit)
    : verifyPublicInstallationSource(directory, encoded, sourceCommit);
  process.stdout.write(JSON.stringify(result) + '\n');
}
if (process.argv[1] && import.meta.url === publicSourceURL(publicSourceResolve(process.argv[1])).href) {
  try { await publicSourceMain(); } catch { process.stderr.write('Public installation source verification failed.\n'); process.exitCode = 1; }
}
