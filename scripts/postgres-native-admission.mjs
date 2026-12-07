import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { postgresNativeJobPlan, verifyPostgresNativeJob, verifyPostgresNativeVolume,
  postgresNativeComposeOverlay } from './postgres-native-job.mjs';
import { verifyPostgresNativeModel, verifyPostgresNativeDatabaseContainer } from './postgres-native-model.mjs';

const message = 'PostgreSQL native installation admission failed; keep traffic closed.';
const fail = () => { throw new Error(message); };
const object = value => value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const image = value => typeof value === 'string' && value.startsWith('sha256:') && sha(value.slice(7));
const postgresImage = 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b';
const maximum = 524288;
function fields(value, expected) {
  if (!object(value) || Object.keys(value).sort().join(',') !== [...expected].sort().join(',')) fail();
}
function coordinates(expected) {
  if (!object(expected) || typeof expected.project !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(expected.project)
      || !image(expected.image)) fail();
  if (!sha(expected.bundleDigest)) fail();
  return { completed: true, bundleDigest: expected.bundleDigest,
    volume: expected.project + '_postgres_native_' + expected.bundleDigest };
}
function installation(expected) {
  if (expected.installationId !== undefined && (typeof expected.installationId !== 'string'
      || !/^[a-f0-9]{32}$/.test(expected.installationId) || /^0+$/.test(expected.installationId))) fail();
}

// The host authenticates image/source and records the job before calling this
// isolated validator. Private Compose data stays in memory and never in output.
export function validatePostgresNativeInstallation(mode, bytes, expected) {
  try {
    if (!['created', 'completed', 'overlay', 'project', 'model', 'database'].includes(mode) || !Buffer.isBuffer(bytes)
        || bytes.length > maximum || !object(expected)) fail();
    installation(expected);
    if (mode === 'overlay') {
      if (bytes.length !== 0) fail();
      const support = coordinates(expected);
      return postgresNativeComposeOverlay({ project: expected.project, bundleDigest: support.bundleDigest });
    }
    if (bytes.length === 0) fail();
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (mode === 'project') {
      fields(value, ['model']);
      if (!image(expected.image) || !object(value.model) || typeof value.model.name !== 'string'
          || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(value.model.name) || value.model.services?.database?.image !== postgresImage) fail();
      return 'MILVAGO-POSTGRES-NATIVE/1 project\n' + value.model.name + '\n';
    }
    if (['model', 'database'].includes(mode)) {
      fields(value, mode === 'model' ? ['model'] : ['model', 'containers']);
      const support = coordinates(expected);
      if (!object(value.model) || value.model.services?.database?.image !== postgresImage) fail();
      verifyPostgresNativeModel(value.model, support, expected.project);
      if (expected.installationId !== undefined
          && value.model.services.database.labels?.['ai.milvago.installation.id'] !== expected.installationId) fail();
      if (mode === 'database') {
        if (!sha(expected.cid) || !image(expected.databaseImage) || !Array.isArray(value.containers) || value.containers.length !== 1) fail();
        verifyPostgresNativeDatabaseContainer(value.containers[0], { project: expected.project,
          image: expected.databaseImage, container: expected.cid, support });
        if (expected.installationId !== undefined
            && value.containers[0].Config.Labels['ai.milvago.installation.id'] !== expected.installationId) fail();
      }
    } else {
      fields(value, ['containers', 'volumes']);
      const plan = postgresNativeJobPlan({ project: expected.project, image: expected.image, operation: expected.operation,
        bundleDigest: expected.operation === 'postgres-support-digest' ? undefined : expected.bundleDigest, nonce: expected.nonce });
      if (!sha(expected.cid) || !Array.isArray(value.containers) || value.containers.length !== 1
          || !Array.isArray(value.volumes) || value.volumes.length !== (plan.volume ? 1 : 0)) fail();
      const row = value.containers[0];
      verifyPostgresNativeJob(row, plan, expected.cid, mode === 'created' ? 'created' : 'completed');
      if (row.Name !== '/mvb-' + expected.nonce || row.Config.Labels['ai.milvago.install.owner'] !== expected.nonce) fail();
      if (plan.volume) verifyPostgresNativeVolume(value.volumes[0], plan);
      if (expected.installationId !== undefined && (row.Config.Labels['ai.milvago.installation.id'] !== expected.installationId
          || plan.volume && value.volumes[0].Labels['ai.milvago.installation.id'] !== expected.installationId)) fail();
    }
    return 'MILVAGO-POSTGRES-NATIVE/1 ' + mode + '\n';
  } catch { fail(); }
}

async function input(stream) {
  if (stream.isTTY) fail();
  const chunks = []; let size = 0;
  const timer = setTimeout(() => stream.destroy(new Error(message)), 30000);
  try {
    for await (const part of stream) {
      const bytes = Buffer.from(part); size += bytes.length; if (size > maximum) fail(); chunks.push(bytes);
    }
    return Buffer.concat(chunks, size);
  } finally { clearTimeout(timer); for (const part of chunks) part.fill(0); }
}
async function main() {
  if (process.argv.length !== 3) fail();
  process.stdout.on('error', () => { process.exitCode = 1; });
  const bytes = await input(process.stdin);
  try {
    const result = validatePostgresNativeInstallation(process.argv[2], bytes, {
      project: process.env.MILVAGO_NATIVE_PROJECT, image: process.env.MILVAGO_NATIVE_IMAGE,
      operation: process.env.MILVAGO_NATIVE_OPERATION, nonce: process.env.MILVAGO_NATIVE_NONCE,
      bundleDigest: process.env.MILVAGO_NATIVE_DIGEST, cid: process.env.MILVAGO_NATIVE_CID,
      databaseImage: process.env.MILVAGO_NATIVE_DATABASE_IMAGE, installationId: process.env.MILVAGO_NATIVE_INSTALLATION_ID || undefined });
    await new Promise((done, reject) => process.stdout.write(result, error => error ? reject(error) : done()));
  } finally { bytes.fill(0); }
}
if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(() => { process.stderr.write(message + '\n'); process.exitCode = 1; });
}
