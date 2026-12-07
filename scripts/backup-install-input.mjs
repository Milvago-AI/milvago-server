import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { backupDeploymentEnvironment, prepareBackupClientEnvelope, validateBackupComposeModel } from './backup-deployment.mjs';

const message = 'Backup installation input is unavailable.';
const unavailable = () => { throw new Error(message); };
const maximumMaterial = 128 * 1024;
const maximumModel = 262144;

// The host installer authenticates the destination image first. This process
// receives only an explicitly bound file; its stdout must go directly to Go's
// independently validating bootstrap, never to a log or a generated host file.
// Container callers must set --log-driver=none: piping stdout alone does not
// prevent the Docker daemon from recording the private stream.
export async function readBackupClientFile(path) {
  if (process.platform !== 'linux' || typeof path !== 'string' || !isAbsolute(path) || path.includes('\0')) unavailable();
  let handle, bytes;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    const permissions = Number(before.mode & 0o7777n);
    if (!before.isFile() || before.nlink !== 1n || before.uid !== BigInt(process.getuid())
        || ![0o400, 0o600].includes(permissions) || before.size < 1n || before.size > BigInt(maximumMaterial)) unavailable();
    bytes = Buffer.alloc(maximumMaterial + 1);
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, length);
      if (!result.bytesRead) break;
      length += result.bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (BigInt(length) !== before.size || before.size !== after.size || before.mtimeNs !== after.mtimeNs
        || before.ctimeNs !== after.ctimeNs || before.ino !== after.ino || before.dev !== after.dev
        || before.uid !== after.uid || before.mode !== after.mode || after.nlink !== 1n) unavailable();
    // Preserve duplicate keys and all original bytes: Go must see and reject
    // them itself, rather than receiving a normalized JSON object.
    return prepareBackupClientEnvelope(bytes.subarray(0, length));
  } catch { unavailable(); }
  finally {
    bytes?.fill(0);
    try { await handle?.close(); } catch { unavailable(); }
  }
}

export function validateInstallBackupModel(bytes, deployment, nativeSupport) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maximumModel) unavailable();
  try {
    const expected = backupDeploymentEnvironment(deployment);
    const model = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return validateBackupComposeModel(model, expected, nativeSupport);
  } catch { unavailable(); }
}

async function readModel(stream) {
  const chunks = [];
  let length = 0;
  const timer = setTimeout(() => stream.destroy(new Error(message)), 30000);
  timer.unref();
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.from(chunk);
      length += bytes.length;
      if (length > maximumModel) unavailable();
      chunks.push(bytes);
    }
    return Buffer.concat(chunks, length);
  } finally {
    clearTimeout(timer);
    for (const bytes of chunks) bytes.fill(0);
  }
}

async function main() {
  if (process.argv.length !== 3) unavailable();
  if (process.argv[2] === 'client-material') {
    const material = await readBackupClientFile('/run/milvago-backup-client.json');
    try {
      process.stdout.on('error', () => { process.exitCode = 1; });
      await new Promise((done, reject) => process.stdout.write(material, error => error ? reject(error) : done()));
    } finally { material.fill(0); }
  } else if (process.argv[2] === 'authentication-script') {
    const { backupAuthenticationScript } = await import('./backup-authentication.mjs');
    process.stdout.write(await backupAuthenticationScript());
  } else if (['validate-model', 'plan-model'].includes(process.argv[2])) {
    const bytes = await readModel(process.stdin);
    try {
      const project = process.env.MILVAGO_POSTGRES_SUPPORT_PROJECT ?? '', digest = process.env.MILVAGO_POSTGRES_SUPPORT_DIGEST ?? '';
      const nativeSupport = project === '' && digest === '' ? undefined
        : { completed: true, bundleDigest: digest, volume: project + '_postgres_native_' + digest };
      const result = validateInstallBackupModel(bytes, { image: process.env.MILVAGO_BACKUP_IMAGE,
        nativeDigest: process.env.MILVAGO_BACKUP_RUNTIME_ID, generation: process.env.MILVAGO_BACKUP_GENERATION }, nativeSupport);
      if (process.argv[2] === 'plan-model') {
        const model = JSON.parse(bytes.toString('utf8'));
        const consumers = ['application', 'identity', 'maintenance', 'projector', 'partitions', 'migrate', 'schema-migrate',
          'historical-worker', 'historical-maintenance', 'identity-maintenance', 'exports', 'backup-scheduler', 'backup-initial-check', 'backup-initial-cycle'];
        process.stdout.write([result.project, ...consumers.filter(name => Object.hasOwn(model.services, name))].join('\n') + '\n');
      }
    } finally { bytes.fill(0); }
  } else unavailable();
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { await main(); }
  catch { console.error(message); process.exitCode = 1; }
}
