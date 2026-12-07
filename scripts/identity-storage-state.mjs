import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, rmdir, unlink } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { dirname, isAbsolute, join, resolve } from 'node:path';

const fail = () => { throw new Error('Identity storage installation state is unavailable; keep traffic closed.'); };
const same = (a, b) => ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'].every(key => a[key] === b[key]);
const ready = Buffer.from('{"identity_storage":"ready"}\n');
const fields = ['source_system_id', 'target_system_id', 'target_database_oid'];
const object = value => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
function exact(value, names) {
  if (!object(value) || Object.keys(value).sort().join(',') !== [...names].sort().join(',')) fail();
}
function instanceID(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value) || /^0+$/.test(value)) fail();
  return value;
}
function coordinates(value) {
  for (const name of fields.slice(0, 2)) {
    if (typeof value[name] !== 'string' || !/^[1-9][0-9]{0,19}$/.test(value[name]) || BigInt(value[name]) > 18446744073709551615n) fail();
  }
  if (value.source_system_id === value.target_system_id || !Number.isInteger(value.target_database_oid)
      || value.target_database_oid < 1 || value.target_database_oid > 4294967295) fail();
}
function decode(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 4096) fail();
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

export function parseIdentityStorageObservation(bytes) {
  try {
    const text = decode(bytes), value = JSON.parse(text);
    exact(value, ['version', ...fields, 'target_state']);
    coordinates(value);
    if (value.version !== 1 || !['empty', 'bound'].includes(value.target_state)) fail();
    const normalized = { version: 1, source_system_id: value.source_system_id, target_system_id: value.target_system_id,
      target_database_oid: value.target_database_oid, target_state: value.target_state };
    if (JSON.stringify(normalized) + '\n' !== text) fail();
    return Object.freeze(normalized);
  } catch { fail(); }
}

function binding(value) {
  exact(value, ['version', 'instance', ...fields, 'phase']);
  coordinates(value); instanceID(value.instance);
  if (value.version !== 1 || !['pending', 'ready'].includes(value.phase)) fail();
  return { version: 1, instance: value.instance, source_system_id: value.source_system_id,
    target_system_id: value.target_system_id, target_database_oid: value.target_database_oid, phase: value.phase };
}
function parseState(bytes) {
  const text = decode(bytes), value = binding(JSON.parse(text));
  if (JSON.stringify(value) + '\n' !== text) fail();
  return value;
}
function equals(a, b) { return a.instance === b.instance && fields.every(name => a[name] === b[name]); }

// Local installation progress cannot prove current identity permissions or
// authorize traffic after a restore. The independent recovery gate still applies.
export function planIdentityStorage(instance, observation, stored) {
  try {
    instanceID(instance);
    exact(observation, ['version', ...fields, 'target_state']); coordinates(observation);
    if (observation.version !== 1 || !['empty', 'bound'].includes(observation.target_state)) fail();
    const current = stored === null ? null : parseState(stored);
    const expected = binding({ version: 1, instance, source_system_id: observation.source_system_id,
      target_system_id: observation.target_system_id, target_database_oid: observation.target_database_oid, phase: 'pending' });
    if (current === null) {
      if (observation.target_state !== 'empty') fail();
      return Object.freeze({ operation: 'prepare', create: true, binding: Object.freeze(expected) });
    }
    if (!equals(current, expected) || (current.phase === 'ready' && observation.target_state !== 'bound')) fail();
    return Object.freeze({ operation: current.phase === 'ready' ? 'check' : 'prepare', create: false, binding: Object.freeze(current) });
  } catch { fail(); }
}

async function directory(path) {
  if (process.platform !== 'linux' || typeof path !== 'string' || path.length > 4096 || !isAbsolute(path)
      || path.includes('\0') || resolve(path) !== path) fail();
  const value = await lstat(path, { bigint: true });
  if (!value.isDirectory() || value.isSymbolicLink() || value.uid !== BigInt(process.getuid())
      || (value.mode & 0o7777n) !== 0o700n || await realpath(path) !== path) fail();
  for (let parent = dirname(path);; parent = dirname(parent)) {
    const ancestor = await lstat(parent, { bigint: true });
    if (!ancestor.isDirectory() || ancestor.isSymbolicLink()
        || ![0n, BigInt(process.getuid())].includes(ancestor.uid)
        || ((ancestor.mode & 0o022n) !== 0n && (ancestor.mode & 0o1000n) === 0n)) fail();
    if (parent === dirname(parent)) break;
  }
  return value;
}
async function syncDirectory(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await handle.sync(); } finally { await handle.close(); }
}
async function readState(parent) {
  const folder = join(parent, 'identity-storage');
  try { await lstat(folder); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  await directory(folder);
  let handle;
  try {
    handle = await open(join(folder, 'state.json'), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.uid !== BigInt(process.getuid())
        || ![0o400n, 0o600n].includes(before.mode & 0o7777n) || before.size < 1n || before.size > 4096n) fail();
    const buffer = Buffer.alloc(4097); let used = 0;
    while (used < buffer.length) {
      const part = await handle.read(buffer, used, buffer.length - used, used);
      if (!part.bytesRead) break;
      used += part.bytesRead;
    }
    if (BigInt(used) !== before.size || !same(before, await handle.stat({ bigint: true }))) fail();
    const bytes = buffer.subarray(0, used); parseState(bytes);
    // Another process may observe a just-renamed file before the first writer's
    // directory fsync. Each runner establishes durability before database work.
    await handle.sync();
    await syncDirectory(folder); await syncDirectory(parent);
    return bytes;
  } finally { await handle?.close(); }
}
async function writeFile(path, value) {
  const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await handle.writeFile(JSON.stringify(value) + '\n'); await handle.sync(); } finally { await handle.close(); }
}
async function createPending(parent, value) {
  const temporary = join(parent, '.identity-storage-' + randomBytes(16).toString('hex'));
  let created = false, renamed = false, written = false;
  try {
    await mkdir(temporary, { mode: 0o700 }); created = true;
    await writeFile(join(temporary, 'state.json'), value); written = true;
    await syncDirectory(temporary);
    try { await rename(temporary, join(parent, 'identity-storage')); renamed = true; }
    catch (error) { if (!['EEXIST', 'ENOTEMPTY'].includes(error.code)) throw error; }
    await syncDirectory(parent);
  } finally {
    if (created && !renamed) {
      if (written) await unlink(join(temporary, 'state.json'));
      await rmdir(temporary);
    }
  }
}
async function markReady(parent, expected) {
  const folder = join(parent, 'identity-storage');
  let current = parseState(await readState(parent));
  if (!equals(current, expected)) fail();
  if (current.phase === 'ready') return;
  const temporary = join(folder, '.state-' + randomBytes(16).toString('hex'));
  let written = false;
  try {
    await writeFile(temporary, { ...binding(expected), phase: 'ready' }); written = true;
    current = parseState(await readState(parent));
    if (!equals(current, expected)) fail();
    if (current.phase !== 'ready') {
      await rename(temporary, join(folder, 'state.json')); written = false;
      await syncDirectory(folder);
    }
  } finally { if (written) await unlink(temporary); }
}

// Callbacks must run the authenticated helper, validate its process result, and
// return only stdout bytes. Credentials stay in their private pipe, never here.
export async function coordinateIdentityStorage({ directory: parent, instance, observe, run, allowPrepare = false }) {
  try {
    if (typeof observe !== 'function' || typeof run !== 'function' || typeof allowPrepare !== 'boolean') fail();
    const anchor = await directory(parent);
    if (!allowPrepare) {
      const current = await readState(parent);
      if (current === null || parseState(current).phase !== 'ready') fail();
    }
    const observed = parseIdentityStorageObservation(await observe());
    let plan = planIdentityStorage(instance, observed, await readState(parent));
    if (plan.operation === 'prepare' && !allowPrepare) fail();
    if (plan.create) {
      await createPending(parent, plan.binding);
      plan = planIdentityStorage(instance, observed, await readState(parent));
    }
    if ((await directory(parent)).ino !== anchor.ino || (await directory(parent)).dev !== anchor.dev) fail();
    let result = await run(plan.operation, plan.binding);
    if (!Buffer.isBuffer(result) || !result.equals(ready)) fail();
    if (plan.operation === 'prepare') {
      result = await run('check', plan.binding);
      if (!Buffer.isBuffer(result) || !result.equals(ready)) fail();
      await markReady(parent, plan.binding);
    }
    return Object.freeze({ phase: 'ready', binding: Object.freeze({ ...plan.binding, phase: 'ready' }) });
  } catch { fail(); }
}
