import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, rmdir, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

const message = 'Recorded Docker job did not complete; keep traffic closed.';
const fail = () => { throw new Error(message); };
const cidValue = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const same = (a, b) => ['dev', 'ino', 'uid', 'gid', 'mode'].every(key => a[key] === b[key]);

async function guard(path, expected) {
  if (typeof path !== 'string' || !isAbsolute(path) || resolve(path) !== path || path.includes('\0') || path.length > 4096) fail();
  const value = await lstat(path, { bigint: true });
  if (!value.isDirectory() || value.isSymbolicLink() || await realpath(path) !== path
      || (process.platform !== 'win32' && (value.uid !== BigInt(process.getuid()) || (value.mode & 0o7777n) !== 0o700n))
      || (expected && !same(value, expected))) fail();
  for (let parent = dirname(path);; parent = dirname(parent)) {
    const entry = await lstat(parent, { bigint: true });
    if (!entry.isDirectory() || entry.isSymbolicLink() || (process.platform !== 'win32'
      && (![0n, BigInt(process.getuid())].includes(entry.uid) || ((entry.mode & 0o022n) !== 0n && (entry.mode & 0o1000n) === 0n)))) fail();
    if (parent === dirname(parent)) break;
  }
  return value;
}

async function syncDirectory(path) {
  // Windows local development cannot establish power-loss durability through
  // Node's directory handles. Production uses this code on a Linux host.
  if (process.platform === 'win32') return;
  const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await handle.sync(); } finally { await handle.close(); }
}

async function privateRecord(path, expected) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > 4096n
        || (process.platform !== 'win32' && (before.uid !== BigInt(process.getuid()) || (before.mode & 0o7777n) !== 0o600n))) fail();
    const bytes = Buffer.alloc(4097), length = Number(before.size);
    const read = await handle.read(bytes, 0, length + 1, 0), after = await handle.stat({ bigint: true });
    if (read.bytesRead !== length || !same(before, after) || before.size !== after.size
        || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs || after.nlink !== 1n
        || bytes.subarray(0, length).toString('utf8') !== JSON.stringify(expected) + '\n') fail();
  } finally { await handle?.close(); }
}

// Cancelling the CLI does not stop the Docker workload. The enclosing runner
// separately contains the recorded container and verifies its terminal state.
export function attachRecordedDockerJob(cid, input, signal, { message, timeoutMs, maxOutputBytes, acceptOutput }) {
  if (typeof message !== 'string' || typeof acceptOutput !== 'function'
      || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 1860000
      || !Number.isInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > 4096
      || !cidValue(cid) || !Buffer.isBuffer(input) || input.length < 1 || input.length > 16384 || signal?.aborted) return Promise.reject(new Error(message));
  const env = {};
  for (const key of ['PATH', 'PATHEXT', 'HOME', 'SystemRoot', 'SystemDrive', 'COMSPEC', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
    'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_API_VERSION']) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return new Promise((resolveResult, reject) => {
    let child;
    try { child = spawn('docker', ['start', '--attach', '--interactive', cid], { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env }); }
    catch { reject(new Error(message)); return; }
    let failed = false, closed = false, size = 0, escalation;
    const chunks = [];
    const cancel = () => {
      if (closed || failed) return;
      failed = true; child.kill('SIGTERM'); escalation = setTimeout(() => child.kill('SIGKILL'), 3000);
    };
    const deadline = setTimeout(cancel, timeoutMs);
    signal?.addEventListener('abort', cancel, { once: true });
    child.on('error', cancel); child.stdin.on('error', cancel);
    child.stdout.on('error', cancel); child.stderr.on('error', cancel); child.stderr.on('data', cancel);
    child.stdout.on('data', part => { size += part.length; if (size > maxOutputBytes) cancel(); else chunks.push(part); });
    child.on('close', (code, killed) => {
      closed = true; clearTimeout(deadline); clearTimeout(escalation); signal?.removeEventListener('abort', cancel);
      child.stdin.destroy();
      const bytes = Buffer.concat(chunks);
      try {
        if (failed || code !== 0 || killed || !acceptOutput(bytes)) reject(new Error(message));
        else resolveResult(bytes);
      } catch { reject(new Error(message)); }
    });
    // Closing the attaching CLI's input can close its hijacked connection before
    // a fast container's response is delivered. The newline frames the request;
    // keep this private pipe alive until the CLI reports the container's exit.
    child.stdin.write(input);
  });
}

// Adapters are trusted host code. They validate their own image, volume, model
// and container contract; this runner owns intent/CID durability and containment.
export async function runRecordedDockerJob({ receiptName, identity, image, reference, input, lockDirectory,
  beforeCreate, create, afterCreate, verify, owns, acceptOutput, attach, signal,
  removeCompleted = false, run = spawnSync, errorMessage = message }) {
  let folder, anchor, rootAnchor, record, cid, intent = false, createdFolder = false, terminal = false, prior = false;
  const command = (args, timeout = 30000) => {
    const result = run('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 262144, windowsHide: true, timeout });
    if (!result || result.error || result.status !== 0 || typeof result.stdout !== 'string'
        || typeof result.stderr !== 'string' || Buffer.byteLength(result.stdout + result.stderr) > 262144) fail();
    return result.stdout;
  };
  const inspect = value => {
    const rows = JSON.parse(command(['inspect', value]));
    if (!Array.isArray(rows) || rows.length !== 1) fail();
    return rows[0];
  };
  const checkAnchor = async () => { await guard(lockDirectory, rootAnchor); await guard(folder, anchor); };
  const save = async next => {
    await checkAnchor();
    if (record) await privateRecord(join(folder, 'receipt.json'), record);
    const temporary = join(folder, '.receipt-' + randomBytes(16).toString('hex'));
    const handle = await open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    try { await handle.writeFile(JSON.stringify(next) + '\n'); await handle.sync(); } finally { await handle.close(); }
    await checkAnchor(); await rename(temporary, join(folder, 'receipt.json')); await syncDirectory(folder); record = next;
  };
  const clear = async () => {
    await checkAnchor(); await privateRecord(join(folder, 'receipt.json'), record);
    await unlink(join(folder, 'receipt.json')); await syncDirectory(folder);
    await rmdir(folder); await syncDirectory(lockDirectory); createdFolder = false;
  };
  const absent = () => {
    // Exact-ID absence acknowledges removal; an empty name lookup does not.
    if (command(['ps', '--all', '--quiet', '--no-trunc', '--filter', 'id=' + cid]).trim() !== '') fail();
  };
  try {
    if (!['identity-job', 'postgres-native-job'].includes(receiptName)
        || !identity || Object.getPrototypeOf(identity) !== Object.prototype
        || Object.keys(identity).some(key => ['version', 'image', 'phase', 'cid'].includes(key))
        || Object.values(identity).some(value => typeof value !== 'string' || value.length > 256 || value.includes('\0'))
        || Buffer.byteLength(JSON.stringify(identity)) > 2048
        || typeof image !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(image) || /^sha256:0+$/.test(image)
        || typeof reference !== 'string' || !reference || reference.startsWith('-') || reference.includes('\0')
        || !Buffer.isBuffer(input) || input.length < 1 || input.length > 16384
        || [run, attach, beforeCreate, create, afterCreate, verify, owns, acceptOutput].some(value => typeof value !== 'function')
        || typeof removeCompleted !== 'boolean' || typeof errorMessage !== 'string' || signal?.aborted) fail();
    rootAnchor = await guard(lockDirectory);
    folder = join(lockDirectory, receiptName);
    // Never replace an unresolved previous attempt, even if Docker sees no CID.
    try { await mkdir(folder, { mode: 0o700 }); }
    catch (error) { prior = error.code === 'EEXIST'; throw error; }
    createdFolder = true; anchor = await guard(folder); await syncDirectory(lockDirectory);
    if (command(['image', 'inspect', reference, '--format', '{{.Id}}']).trim() !== image) fail();
    const context = { command, inspect };
    await beforeCreate(context);
    intent = true;
    await save({ version: 1, ...identity, image, phase: 'creating', cid: null });
    cid = await create(context);
    if (!cidValue(cid)) { cid = null; fail(); }
    verify(inspect(cid), cid, 'created');
    await afterCreate(context, cid);
    await save({ ...record, phase: 'created', cid });
    await privateRecord(join(folder, 'receipt.json'), record); await checkAnchor();
    if (signal?.aborted) fail();
    const output = await attach(cid, input, signal);
    if (!Buffer.isBuffer(output) || !acceptOutput(output) || signal?.aborted) fail();
    verify(inspect(cid), cid, 'completed');
    if (removeCompleted) { command(['rm', cid]); absent(); }
    terminal = true;
    await clear();
    return Object.freeze({ completed: true, output });
  } catch {
    let contained = !intent;
    if (intent && cidValue(cid)) {
      try {
        let row = inspect(cid);
        if (!owns(row, cid)) fail();
        command(['stop', '--time', '15', cid], 25000);
        row = inspect(cid);
        if (!owns(row, cid) || row.State?.Running !== false || row.State?.Pid !== 0 || row.State?.Restarting) fail();
        command(['rm', cid]); absent(); contained = true;
      } catch { contained = false; }
    }
    try {
      if (createdFolder && (contained || terminal)) {
        if (record) await clear();
        else if (!intent) { await checkAnchor(); await rmdir(folder); await syncDirectory(lockDirectory); createdFolder = false; }
      }
    } catch { contained = false; }
    const error = new Error(errorMessage);
    if ((intent && !contained && !terminal) || createdFolder || prior) error.retainStartupLock = true;
    throw error;
  }
}
