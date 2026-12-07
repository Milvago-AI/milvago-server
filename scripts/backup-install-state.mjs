import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, rmdir, unlink } from 'node:fs/promises';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { backupDeploymentEnvironment } from './backup-deployment.mjs';

const message = 'Backup installation state is unavailable; application startup remains blocked.';
const unavailable = () => { throw new Error(message); };
const tokenPattern = /^[0-9a-f]{64}$/;

function identity(deployment) {
  backupDeploymentEnvironment(deployment);
  return JSON.stringify({ image: deployment.image, nativeDigest: deployment.nativeDigest, generation: deployment.generation });
}

function stateText(phase, deployment) {
  return JSON.stringify({ version: 1, phase, deployment: identity(deployment) }) + '\n';
}

// This is installation progress only. It cannot authorize a physical restore,
// assert current identity permissions, or replace independent native checks.
export function planBackupInstallation(deployment, raw) {
  try {
    const target = identity(deployment);
    if (raw === null) return Object.freeze({ phase: 'pending', writePending: true, upgrade: false });
    if (typeof raw !== 'string' || Buffer.byteLength(raw) > 8192) unavailable();
    const state = JSON.parse(raw);
    if (!state || state.version !== 1 || !['pending', 'verified'].includes(state.phase)
        || Object.keys(state).sort().join(',') !== 'deployment,phase,version') unavailable();
    const prior = JSON.parse(state.deployment);
    if (state.deployment !== identity(prior) || raw !== stateText(state.phase, prior)
        || prior.generation !== deployment.generation) unavailable();
    if (state.deployment === target) return Object.freeze({ phase: state.phase, writePending: false, upgrade: false });
    // A software upgrade preserves the private generation. Once staged, only
    // that authenticated target may resume; an older installer cannot bypass it.
    if (state.phase !== 'verified') unavailable();
    return Object.freeze({ phase: 'pending', writePending: true, upgrade: true });
  } catch { unavailable(); }
}

async function anchor(directory) {
  if (process.platform !== 'linux' || typeof directory !== 'string' || !isAbsolute(directory)
      || directory.includes('\0') || resolve(directory) !== directory) unavailable();
  const info = await lstat(directory);
  if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid()
      || (info.mode & 0o7777) !== 0o700 || await realpath(directory) !== directory) unavailable();
}

async function readPublic(path, maximum = 8192) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.uid !== BigInt(process.getuid())
        || ![0o400n, 0o600n].includes(before.mode & 0o7777n)
        || before.size < 1n || before.size > BigInt(maximum)) unavailable();
    const bytes = Buffer.alloc(maximum + 1);
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, length);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (BigInt(length) !== before.size || ['dev', 'ino', 'size', 'uid', 'mode', 'nlink', 'mtimeNs', 'ctimeNs']
      .some(key => before[key] !== after[key])) unavailable();
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
  } catch (error) {
    if (!handle && error.code === 'ENOENT') {
      // ENOENT may also mean a dangling symlink. Missing is the sole safe case.
      try { await lstat(path); } catch (missing) { if (missing.code === 'ENOENT') return null; }
    }
    unavailable();
  } finally { await handle?.close(); }
}

async function syncDirectory(directory) {
  const handle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await handle.sync(); } finally { await handle.close(); }
}

async function save(directory, contents, name = 'backup-initialized.json') {
  const temporary = join(directory, '.backup-state-' + randomBytes(16).toString('hex'));
  let handle, created = false;
  try {
    handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    created = true;
    await handle.writeFile(contents);
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, join(directory, name));
    created = false;
    await syncDirectory(directory);
  } finally {
    await handle?.close();
    if (created) await unlink(temporary);
  }
}

async function owner(directory, token) {
  if (typeof token !== 'string' || !tokenPattern.test(token)) unavailable();
  const lock = join(directory, 'startup.lock');
  await anchor(lock);
  const stored = await readPublic(join(lock, 'owner'), 65);
  if (stored === null || !tokenPattern.test(stored.slice(0, -1)) || stored !== stored.slice(0, -1) + '\n'
      || !timingSafeEqual(Buffer.from(stored.slice(0, -1)), Buffer.from(token))) unavailable();
  return lock;
}

// The host keeps this lock through migrations and application startup. Stale
// locks fail closed; removing one requires explicit operator investigation.
export async function acquireBackupInstallation(directory) {
  try {
    await anchor(directory);
    const lock = join(directory, 'startup.lock');
    await mkdir(lock, { mode: 0o700 });
    const token = randomBytes(32).toString('hex');
    const handle = await open(join(lock, 'owner'), 'wx', 0o600);
    try { await handle.writeFile(token + '\n'); await handle.sync(); } finally { await handle.close(); }
    await syncDirectory(lock);
    await syncDirectory(directory);
    return token;
  } catch { unavailable(); }
}

export async function beginBackupInstallation(directory, deployment, token) {
  try {
    await anchor(directory);
    await owner(directory, token);
    const result = planBackupInstallation(deployment, await readPublic(join(directory, 'backup-initialized.json')));
    if (result.writePending) await save(directory, stateText('pending', deployment));
    return result;
  } catch { unavailable(); }
}

// Image and native identity come from the authenticated release, never from
// the persisted configuration. Only the private-volume generation is reused.
export async function configureBackupInstallation(directory, release, token, generation) {
  try {
    await anchor(directory);
    await owner(directory, token);
    if (!release || Object.getPrototypeOf(release) !== Object.prototype
        || Object.keys(release).sort().join(',') !== 'image,nativeDigest') unavailable();
    const raw = await readPublic(join(directory, 'backup-deployment.json'));
    const state = await readPublic(join(directory, 'backup-initialized.json'));
    let previous;
    if (raw !== null) {
      previous = JSON.parse(raw);
      identity(previous);
      if (raw !== JSON.stringify(previous) + '\n') unavailable();
      if (generation !== undefined && generation !== previous.generation) unavailable();
    } else if (state !== null) unavailable();
    const deployment = { image: release.image, nativeDigest: release.nativeDigest,
      generation: previous?.generation ?? generation ?? randomBytes(16).toString('hex') };
    const plan = planBackupInstallation(deployment, state);
    // Persist the coordinates before pending. A crash here has not mutated PG;
    // the next invocation must still establish pending before doing so.
    await save(directory, JSON.stringify(deployment) + '\n', 'backup-deployment.json');
    if (plan.writePending) await save(directory, stateText('pending', deployment));
    return Object.freeze({ deployment: Object.freeze(deployment), ...plan });
  } catch { unavailable(); }
}

// Only the coordinator calls this after both repositories pass native readiness.
export async function verifyBackupInstallation(directory, deployment, token) {
  try {
    await anchor(directory);
    await owner(directory, token);
    const raw = await readPublic(join(directory, 'backup-initialized.json'));
    const plan = planBackupInstallation(deployment, raw);
    if (raw === null || plan.writePending) unavailable();
    if (plan.phase === 'pending') await save(directory, stateText('verified', deployment));
  } catch { unavailable(); }
}

export async function releaseBackupInstallation(directory, token) {
  try {
    await anchor(directory);
    const lock = await owner(directory, token);
    await unlink(join(lock, 'owner'));
    await rmdir(lock);
    await syncDirectory(directory);
  } catch { unavailable(); }
}

async function main() {
  if (process.argv.length !== 3) unavailable();
  const directory = '/run/milvago-backup-state';
  const command = process.argv[2], token = process.env.MILVAGO_BACKUP_LOCK;
  if (command === 'acquire') {
    process.stdout.write(await acquireBackupInstallation(directory) + '\n');
  } else if (command === 'release') {
    await releaseBackupInstallation(directory, token);
  } else if (command === 'configure') {
    const result = await configureBackupInstallation(directory, { image: process.env.MILVAGO_BACKUP_IMAGE,
      nativeDigest: process.env.MILVAGO_BACKUP_RUNTIME_ID }, token, process.env.MILVAGO_BACKUP_GENERATION);
    process.stdout.write(result.deployment.generation + '\n' + result.phase + '\n');
  } else {
    const deployment = { image: process.env.MILVAGO_BACKUP_IMAGE,
      nativeDigest: process.env.MILVAGO_BACKUP_RUNTIME_ID, generation: process.env.MILVAGO_BACKUP_GENERATION };
    if (command === 'begin') process.stdout.write((await beginBackupInstallation(directory, deployment, token)).phase + '\n');
    else if (command === 'verify') await verifyBackupInstallation(directory, deployment, token);
    else unavailable();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { await main(); } catch { console.error(message); process.exitCode = 1; }
}
