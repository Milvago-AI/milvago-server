import { constants } from 'node:fs';
import { link, lstat, open, realpath, unlink } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { backupComposeArguments } from './backup-authentication.mjs';
import { identityStoragePlacement } from './identity-storage-model.mjs';
import { preparePostgresNativeSupport, postgresNativeComposeOverlay } from './postgres-native-job.mjs';
import { verifyPostgresNativeModel, verifyPostgresNativeDatabaseContainer } from './postgres-native-model.mjs';

const message = 'PostgreSQL native startup is unavailable; keep traffic closed.';
const fail = () => { throw new Error(message); };
const cid = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const imageId = value => typeof value === 'string' && value.startsWith('sha256:') && cid(value.slice(7));
const identifier = value => typeof value === 'string' && /^[a-z_][a-z0-9_]{0,62}$/.test(value);
const postgresImage = 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b';

function command(run, args, { timeout = 30000, ...options } = {}) {
  const result = run('docker', args, { encoding: 'utf8', stdio: [Object.hasOwn(options, 'input') ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    maxBuffer: 262144, windowsHide: true, timeout, ...options });
  if (!result || result.error || result.status !== 0 || typeof result.stdout !== 'string'
      || typeof result.stderr !== 'string' || Buffer.byteLength(result.stdout + result.stderr) > 262144) fail();
  return result.stdout;
}
function rendered(composeArgs, run) {
  const value = JSON.parse(command(run, ['compose', ...composeArgs, 'config', '--format', 'json']));
  if (typeof value.name !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(value.name)
      || value.services?.database?.image !== postgresImage) fail();
  return value;
}
async function directory(path, privateMode = false) {
  const value = await lstat(path, { bigint: true });
  if (!value.isDirectory() || value.isSymbolicLink() || await realpath(path) !== path
      || process.platform !== 'win32' && (value.uid !== BigInt(process.getuid())
        || (privateMode ? (value.mode & 0o7777n) !== 0o700n : (value.mode & 0o022n) !== 0n))) fail();
  return value;
}
const same = (before, after) => ['dev', 'ino', 'uid', 'gid', 'mode'].every(key => before[key] === after[key]);
async function publishOverlay(startupLock, bundleDigest, bytes) {
  const parent = dirname(startupLock), anchor = await directory(parent), lock = await directory(startupLock, true);
  const path = join(parent, 'compose.postgres-native-' + bundleDigest + '.json');
  const pendingPath = path + '.pending', expected = Buffer.from(bytes);
  if (expected.length < 1 || expected.length > 4096) fail();
  const checkAnchor = async () => {
    if (!same(anchor, await directory(parent)) || !same(lock, await directory(startupLock, true))) fail();
  };
  const syncParent = async () => {
    await checkAnchor();
    if (process.platform !== 'win32') {
      const folder = await open(parent, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { await folder.sync(); } finally { await folder.close(); }
    }
    await checkAnchor();
  };
  const sameFile = (first, second) => same(first, second) && first.size === second.size
    && first.nlink === second.nlink && first.mtimeNs === second.mtimeNs && first.ctimeNs === second.ctimeNs;
  const inspect = async (handle, prefix) => {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || ![1n, 2n].includes(before.nlink) || before.size > BigInt(expected.length)
        || !prefix && before.size !== BigInt(expected.length)
        || process.platform !== 'win32' && (before.uid !== BigInt(process.getuid()) || (before.mode & 0o7777n) !== 0o600n)) fail();
    const actual = Buffer.alloc(Number(before.size) + 1), read = await handle.read(actual, 0, actual.length, 0);
    const after = await handle.stat({ bigint: true });
    if (read.bytesRead !== Number(before.size) || !sameFile(before, after)
        || !actual.subarray(0, read.bytesRead).equals(expected.subarray(0, read.bytesRead))) fail();
    return after;
  };
  const read = async (name, prefix = false) => {
    let handle;
    try {
      handle = await open(name, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const value = await inspect(handle, prefix);
      if (!prefix && process.platform !== 'win32') await handle.sync();
      return value;
    } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    finally { await handle?.close(); }
  };
  const paired = (final, pending) => {
    const identical = final && pending && final.dev === pending.dev && final.ino === pending.ino;
    if (identical ? final.nlink !== 2n || pending.nlink !== 2n
      : final?.nlink !== undefined && final.nlink !== 1n || pending?.nlink !== undefined && pending.nlink !== 1n) fail();
  };
  let final = await read(path), pending = await read(pendingPath, true);
  paired(final, pending);
  if (!final) {
    let handle;
    try {
      await checkAnchor();
      handle = await open(pendingPath, constants.O_RDWR | constants.O_NOFOLLOW | constants.O_NONBLOCK
        | (pending ? 0 : constants.O_CREAT | constants.O_EXCL), 0o600);
      const before = await inspect(handle, true);
      if (before.nlink !== 1n || pending && !sameFile(pending, before)) fail();
      // An interrupted append leaves only a verified prefix in the private
      // staging name. The final Compose path appears only after file fsync.
      let offset = Number(before.size);
      while (offset < expected.length) {
        const written = await handle.write(expected, offset, expected.length - offset, offset);
        if (written.bytesWritten < 1) fail(); offset += written.bytesWritten;
      }
      await handle.sync();
      const complete = await inspect(handle, false);
      if (complete.nlink !== 1n) fail();
    } finally { await handle?.close(); }
    await syncParent();
    try { await link(pendingPath, path); } catch (error) { if (error.code !== 'EEXIST') throw error; }
    // Keep the staging name durable until the final name is durable as well.
    await syncParent();
    final = await read(path); pending = await read(pendingPath);
    if (!final || !pending) fail(); paired(final, pending);
  }
  if (pending) {
    await syncParent();
    if (!sameFile(pending, await lstat(pendingPath, { bigint: true }))) fail();
    await unlink(pendingPath); await syncParent();
  }
  final = await read(path);
  if (!final || final.nlink !== 1n) fail();
  await checkAnchor();
  return path;
}

export function buildLocalPostgresSupportImage({ project, run = spawnSync }) {
  try {
    if (typeof run !== 'function' || typeof project !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(project)) fail();
    const root = fileURLToPath(new URL('../', import.meta.url)), tag = project + '-backup:local';
    const result = run('docker', ['build', '--file', join(root, 'deploy/pgbackrest/Dockerfile'), '--tag', tag, root],
      { stdio: 'inherit', windowsHide: true, timeout: 1800000 });
    if (!result || result.error || result.status !== 0) fail();
    const image = command(run, ['image', 'inspect', tag, '--format', '{{.Id}}']).trim();
    if (!imageId(image)) fail();
    return image;
  } catch { fail(); }
}

// The enclosing startup lock covers publication and every later migration/start.
// Stop all managed writers before the caller starts PostgreSQL with this overlay.
export async function prepareLocalPostgresNative({ composeArgs, startupLock, run = spawnSync, signal,
  buildImage = buildLocalPostgresSupportImage, prepareSupport = preparePostgresNativeSupport }) {
  try {
    composeArgs = backupComposeArguments(composeArgs);
    if (typeof run !== 'function' || typeof buildImage !== 'function' || typeof prepareSupport !== 'function'
        || typeof startupLock !== 'string' || !startupLock || startupLock.includes('\0')) fail();
    startupLock = resolve(startupLock); await directory(startupLock, true);
    const model = rendered(composeArgs, run), placement = identityStoragePlacement(JSON.stringify(model));
    const image = buildImage({ project: model.name, run });
    if (!imageId(image)) fail();
    const support = await prepareSupport({ project: model.name, image, lockDirectory: startupLock, run, signal });
    if (support?.completed !== true || !cid(support.bundleDigest)
        || support.volume !== model.name + '_postgres_native_' + support.bundleDigest) fail();
    const overlay = await publishOverlay(startupLock, support.bundleDigest,
      postgresNativeComposeOverlay({ project: model.name, bundleDigest: support.bundleDigest }));
    const args = backupComposeArguments([...composeArgs, '-f', overlay]), final = rendered(args, run);
    verifyPostgresNativeModel(final, support, model.name);
    const stopped = [...placement.stopped, ...['backup-scheduler', 'backup-initial-check', 'backup-initial-cycle']
      .filter(name => Object.hasOwn(model.services, name))];
    command(run, ['compose', ...args, 'stop', '--timeout', '120', ...stopped], { timeout: 150000 });
    return Object.freeze({ composeArgs: Object.freeze(args), support,
      restartBackupScheduler: Object.hasOwn(model.services, 'backup-scheduler') });
  } catch (cause) {
    const error = new Error(message); if (cause?.retainStartupLock) error.retainStartupLock = true; throw error;
  }
}

export async function admitPostgresNativeDatabase({ composeArgs, support, database, migrationRole, runtimeRole, projectorRole,
  restartBackupScheduler = false, run = spawnSync }) {
  try {
    composeArgs = backupComposeArguments(composeArgs);
    if (![database, migrationRole, runtimeRole, projectorRole].every(identifier)
        || new Set([migrationRole, runtimeRole, projectorRole]).size !== 3 || typeof run !== 'function'
        || typeof restartBackupScheduler !== 'boolean') fail();
    const model = rendered(composeArgs, run); verifyPostgresNativeModel(model, support);
    const container = command(run, ['compose', ...composeArgs, 'ps', '--all', '--quiet', 'database']).trim();
    if (!cid(container)) fail();
    const rows = JSON.parse(command(run, ['inspect', container]));
    const expectedImage = command(run, ['image', 'inspect', postgresImage, '--format', '{{.Id}}']).trim();
    if (!imageId(expectedImage) || !Array.isArray(rows) || rows.length !== 1) fail();
    const row = rows[0];
    verifyPostgresNativeDatabaseContainer(row, { project: model.name, image: expectedImage, container, support });
    const sql = await open(new URL('../deploy/postgres-native-support.sql', import.meta.url), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let asset;
    try {
      const before = await sql.stat({ bigint: true });
      if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > 16384n) fail();
      asset = Buffer.alloc(Number(before.size) + 1); const read = await sql.read(asset, 0, asset.length, 0);
      const after = await sql.stat({ bigint: true });
      if (!same(before, after) || before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs
          || after.nlink !== 1n || read.bytesRead !== Number(before.size)) fail();
      asset = asset.subarray(0, read.bytesRead);
    } finally { await sql.close(); }
    // Only public role/database names cross the host argument boundary. The
    // administrator credential stays in the database container's environment.
    const script = 'set -eu\nPGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=5 exec psql -X -w -h 127.0.0.1 -U postgres -d "$1" '
      + '-qAt -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate --set=milvago_native_managed=true '
      + '--set=milvago_native_migration_role="$2" --set=milvago_native_runtime_role="$3" --set=milvago_native_projector_role="$4"';
    const acknowledgement = 'milvago-native-support-ready\n';
    const input = Buffer.concat([asset, Buffer.from("\nSELECT 'milvago-native-support-ready';\n")]);
    if (command(run, ['compose', ...composeArgs, 'exec', '-T', 'database', 'sh', '-c', script, 'postgres-native-admission',
      database, migrationRole, runtimeRole, projectorRole], { input, timeout: 30000 }) !== acknowledgement) fail();
    if (restartBackupScheduler) {
      if (!Object.hasOwn(model.services, 'backup-scheduler')) fail();
      command(run, ['compose', ...composeArgs, 'up', '-d', '--no-deps', '--no-build', 'backup-scheduler']);
    }
    return Object.freeze({ admitted: true });
  } catch { fail(); }
}
