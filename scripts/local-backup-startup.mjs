import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, rmdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { backupComposeArguments } from './backup-authentication.mjs';
import { backupDeploymentEnvironment } from './backup-deployment.mjs';
import { prepareCompactBackupRuntime, checkInitialBackupReadiness } from './backup-runtime.mjs';

const unavailable = () => { throw new Error('Local backup startup is unavailable; application startup remains blocked.'); };

async function publicFile(path) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > 8192n
        || (process.platform !== 'win32' && (before.uid !== BigInt(process.getuid()) || (before.mode & 0o022n) !== 0n))) unavailable();
    const bytes = Buffer.alloc(8193);
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, length);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (BigInt(length) !== before.size || before.size !== after.size || before.mtimeNs !== after.mtimeNs
        || before.dev !== after.dev || before.ino !== after.ino || before.uid !== after.uid || before.mode !== after.mode || after.nlink !== 1n) unavailable();
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
  } catch (error) {
    if (!handle && error.code === 'ENOENT') return null;
    unavailable();
  } finally { await handle?.close(); }
}

async function saveState(directory, value) {
  const temporary = join(directory, '.backup-state-' + randomBytes(16).toString('hex'));
  let handle;
  try {
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(value);
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, join(directory, 'backup-initialized.json'));
    // Windows has no portable directory fsync through Node. This state is a
    // local provisioning aid, never an external recovery or identity authority.
    if (process.platform !== 'win32') {
      const parent = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { await parent.sync(); } finally { await parent.close(); }
    }
  } finally {
    await handle?.close();
    try { await unlink(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

async function envelope(stream) {
  if (!stream || typeof stream[Symbol.asyncIterator] !== 'function' || typeof stream.destroy !== 'function' || stream.isTTY) unavailable();
  const chunks = [];
  let length = 0;
  const timeout = setTimeout(() => stream.destroy(new Error('Local backup input timed out.')), 30000);
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.from(chunk);
      length += bytes.length;
      if (length > 128 * 1024) unavailable();
      chunks.push(bytes);
    }
    if (!length) unavailable();
    return Buffer.concat(chunks, length);
  } finally { clearTimeout(timeout); }
}

// Explicitly trusted local development images only. Production installation
// authenticates release images independently before transmitting any material.
// The provisioning state below must never authorize a physical restore.
export async function withLocalBackupStartup({ composeArgs, directory, start,
  argv = process.argv.slice(2), stdin, run = spawnSync }) {
  if (typeof directory !== 'string' || !directory || typeof start !== 'function' || typeof run !== 'function'
      || !Array.isArray(argv) || argv.some(value => typeof value !== 'string')) unavailable();
  composeArgs = backupComposeArguments(composeArgs);
  try {
    // The production installer keeps its state separate from realm secrets.
    // A local startup must never bypass that persisted archive overlay.
    await lstat(join(directory, '..', 'production-backup'));
    unavailable();
  } catch (error) { if (error.code !== 'ENOENT') unavailable(); }
  const parent = await lstat(directory);
  if (!parent.isDirectory() || parent.isSymbolicLink()
      || (process.platform !== 'win32' && (parent.uid !== process.getuid() || (parent.mode & 0o022) !== 0))) unavailable();
  const lock = join(directory, 'startup.lock');
  let locked = false, retainLock = false;
  try {
    // Keep the lock through migrations and application startup, including when
    // backups are disabled. A second local initializer cannot bypass a pending one.
    await mkdir(lock, { mode: 0o700 });
    locked = true;
    const raw = await publicFile(join(directory, 'backup-deployment.json'));
    const stateRaw = await publicFile(join(directory, 'backup-initialized.json'));
    const bootstrap = argv.includes('--backup-bootstrap');
    const trusted = argv.includes('--trust-local-backup-image');
    if (raw === null) {
      if (stateRaw !== null || bootstrap || trusted) unavailable();
      return await start({ composeArgs, run, startupLock: lock });
    }
    if (!trusted) unavailable();
    const deployment = JSON.parse(raw);
    const environment = backupDeploymentEnvironment(deployment);
    const identity = JSON.stringify({ image: deployment.image, nativeDigest: deployment.nativeDigest, generation: deployment.generation });
    let phase = 'pending';
    if (stateRaw !== null) {
      const state = JSON.parse(stateRaw);
      if (!state || state.version !== 1 || !['pending', 'verified'].includes(state.phase)
          || state.deployment !== identity || Object.keys(state).sort().join(',') !== 'deployment,phase,version'
          || JSON.stringify(state) + '\n' !== stateRaw) unavailable();
      phase = state.phase;
    }
    if (bootstrap && phase === 'verified') unavailable();
    const args = backupComposeArguments([...composeArgs, '-f', fileURLToPath(new URL('../compose.backup.yaml', import.meta.url)),
      '--profile', 'backup', '--profile', 'backup-prepare', '--profile', 'backup-observe']);
    const invoke = (binary, command, options = {}) => run(binary, command, { ...options,
      env: { ...process.env, ...environment } });
    const state = current => JSON.stringify({ version: 1, phase: current, deployment: identity }) + '\n';
    // Commit pending before any database mutation. A failed bootstrap cannot
    // silently become an ordinary unprotected startup on the next invocation.
    if (stateRaw === null) await saveState(directory, state('pending'));
    const material = bootstrap ? await envelope(stdin ?? process.stdin) : null;
    try {
      await prepareCompactBackupRuntime({ composeArgs: args, deployment, run: invoke, startScheduler: phase !== 'pending',
        ...(bootstrap ? { clientMaterial: material } : { reuseClientMaterial: true }) });
    } finally { material?.fill(0); }
    const compose = (command, timeout = 35000) => {
      const result = invoke('docker', ['compose', ...args, ...command],
        { encoding: 'utf8', windowsHide: true, timeout, maxBuffer: 262144 });
      if (!result || result.error || result.status !== 0 || typeof result.stdout !== 'string' || typeof result.stderr !== 'string'
          || Buffer.byteLength(result.stdout + result.stderr) > 262144) unavailable();
    };
    if (phase === 'pending') {
      compose(['stop', '--timeout', '120', 'backup-scheduler'], 150000);
      try {
        compose(['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from',
          'backup-initial-cycle', 'backup-initial-cycle'], 12 * 3600000 + 60000);
      } finally {
        // Stopping the host Docker CLI does not stop the remote native worker.
        compose(['stop', '--timeout', '15', 'backup-initial-cycle']);
      }
      await checkInitialBackupReadiness({ composeArgs: args, deployment, run: invoke });
      await saveState(directory, state('verified'));
      compose(['up', '-d', '--no-deps', '--no-build', 'backup-scheduler']);
    }
    return await start({ composeArgs: args, run: invoke, startupLock: lock });
  } catch (error) { retainLock = error?.retainStartupLock === true; unavailable(); }
  finally { if (locked && !retainLock) await rmdir(lock); }
}
