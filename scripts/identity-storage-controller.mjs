import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { coordinateIdentityStorage } from './identity-storage-state.mjs';

const message = 'Identity installation did not complete; keep traffic closed.';
const fail = () => { throw new Error(message); };
const limit = 16384;

export function parseIdentityInstallRequest(bytes) {
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > limit) fail();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const value = JSON.parse(text);
    if (!value || Object.getPrototypeOf(value) !== Object.prototype
        || Object.keys(value).sort().join(',') !== 'instance,source_url,target_url,version'
        || value.version !== 1 || typeof value.instance !== 'string'
        || !/^[a-f0-9]{64}$/.test(value.instance) || /^0+$/.test(value.instance)) fail();
    for (const name of ['source_url', 'target_url']) {
      if (typeof value[name] !== 'string' || !value[name] || value[name].length > 8192 || /[\0\r\n]/.test(value[name])) fail();
    }
    const result = { version: 1, instance: value.instance, source_url: value.source_url, target_url: value.target_url };
    if (JSON.stringify(result) + '\n' !== text) fail();
    return Object.freeze(result);
  } catch { fail(); }
}

// The fixed helper and empty inherited environment keep credentials in the pipe.
// Wait for close, including after cancellation, before reporting a job failure.
export function invokeIdentityHelper(operation, request, signal) {
  if (!['observe', 'prepare', 'check'].includes(operation) || !Buffer.isBuffer(request) || request.length < 1 || request.length > limit || signal?.aborted) return Promise.reject(new Error(message));
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn('/milvago-identity-storage', [operation], {
        shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
        env: { HOME: '/nonexistent', TMPDIR: '/scratch' },
      });
    } catch { reject(new Error(message)); return; }
    let failed = false, closed = false, size = 0, escalation;
    const chunks = [];
    const stop = () => {
      if (failed || closed) return;
      failed = true;
      child.kill('SIGTERM');
      if (!escalation) escalation = setTimeout(() => child.kill('SIGKILL'), 3000);
    };
    const deadline = setTimeout(stop, operation === 'prepare' ? 1805000 : 25000);
    signal?.addEventListener('abort', stop, { once: true });
    child.on('error', stop);
    child.stdin.on('error', stop);
    child.stdout.on('error', stop);
    child.stderr.on('error', stop);
    child.stdout.on('data', bytes => {
      size += bytes.length;
      if (size > 4096) stop(); else chunks.push(bytes);
    });
    child.stderr.on('data', stop);
    child.on('close', (code, killed) => {
      closed = true;
      clearTimeout(deadline); clearTimeout(escalation);
      signal?.removeEventListener('abort', stop);
      if (failed || code !== 0 || killed) reject(new Error(message));
      else resolve(Buffer.concat(chunks, size));
    });
    child.stdin.end(request);
  });
}

export async function runIdentityStorageController({ mode, input, directory = '/state', invoke = invokeIdentityHelper, signal }) {
  try {
    if (!['install', 'check'].includes(mode) || typeof invoke !== 'function' || signal?.aborted) fail();
    const request = parseIdentityInstallRequest(input);
    const call = (operation, value) => invoke(operation, Buffer.from(JSON.stringify(value) + '\n'), signal);
    await coordinateIdentityStorage({ directory, instance: request.instance, allowPrepare: mode === 'install',
      observe: () => call('observe', { version: 1, source_url: request.source_url, target_url: request.target_url }),
      run: (operation, binding) => call(operation, { version: 1, instance: binding.instance,
        source_system_id: binding.source_system_id, target_system_id: binding.target_system_id,
        target_database_oid: binding.target_database_oid, source_url: request.source_url, target_url: request.target_url }),
    });
    return Buffer.from('{"identity_storage":"ready"}\n');
  } catch { fail(); }
}

// Compose keeps the container's stdin open after the attaching client closes its
// pipe. The canonical newline terminates this single request; waiting for EOF
// would prevent every valid Compose-created job from doing useful work.
export function readIdentityRequest(stream, signal) {
  if (!stream || stream.isTTY || typeof stream.on !== 'function' || typeof stream.pause !== 'function' || typeof stream.destroy !== 'function'
      || signal?.aborted) return Promise.reject(new Error(message));
  return new Promise((resolve, reject) => {
    const parts = []; let length = 0, settled = false;
    const finish = (error, bytes) => {
      if (settled) return;
      settled = true; clearTimeout(deadline);
      stream.removeListener('data', data); stream.removeListener('end', end); stream.removeListener('error', failure);
      signal?.removeEventListener('abort', failure); stream.pause(); stream.destroy();
      stream.unref?.();
      if (error) reject(new Error(message)); else resolve(bytes);
    };
    const failure = () => finish(true);
    const end = () => finish(true);
    const data = part => {
      try {
        if (!Buffer.isBuffer(part) && !(part instanceof Uint8Array)) fail();
        const bytes = Buffer.from(part); length += bytes.length;
        if (length > limit) fail();
        parts.push(bytes);
        const newline = bytes.indexOf(10);
        if (newline !== -1) {
          if (newline !== bytes.length - 1) fail();
          const frame = Buffer.concat(parts, length);
          parseIdentityInstallRequest(frame);
          finish(false, frame);
        }
      } catch { finish(true); }
    };
    const deadline = setTimeout(failure, 30000);
    signal?.addEventListener('abort', failure, { once: true });
    stream.on('data', data); stream.once('end', end); stream.once('error', failure);
  });
}
async function main() {
  if (process.platform !== 'linux' || process.getuid() === 0 || process.argv.length !== 3 || !['install', 'check'].includes(process.argv[2])) fail();
  const controller = new AbortController();
  const abort = () => { controller.abort(); };
  process.once('SIGTERM', abort); process.once('SIGINT', abort);
  let input;
  try {
    input = await readIdentityRequest(process.stdin, controller.signal);
    const output = await runIdentityStorageController({ mode: process.argv[2], input, signal: controller.signal });
    process.stdout.write(output);
  } finally {
    input?.fill(0);
    process.removeListener('SIGTERM', abort); process.removeListener('SIGINT', abort);
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { await main(); } catch { process.stderr.write(message + '\n'); process.exitCode = 1; }
}
