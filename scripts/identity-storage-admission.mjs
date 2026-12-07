import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { identityStoragePrivateInput } from './identity-storage-model.mjs';
import { identityJobPlan, verifyIdentityJob, verifyIdentityStateVolume } from './identity-storage-job.mjs';

const message = 'Identity storage admission failed; keep traffic closed.';
const fail = () => { throw new Error(message); };
const object = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const baseKeys = ['image', 'reference', 'mode', 'project', 'installationId', 'installationDirectory'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

function plan(model, expected, bound) {
  if (!object(expected, [...baseKeys, ...(bound ? ['modelSha256'] : [])])
      || !['install', 'check'].includes(expected.mode)
      || typeof expected.reference !== 'string' || !/^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$/.test(expected.reference)
      || /@sha256:0+$/.test(expected.reference)
      || typeof expected.installationId !== 'string' || !/^[a-f0-9]{32}$/.test(expected.installationId) || /^0+$/.test(expected.installationId)
      || typeof expected.installationDirectory !== 'string' || !expected.installationDirectory.startsWith('/')
      || expected.installationDirectory === '/' || resolve(expected.installationDirectory) !== expected.installationDirectory
      || expected.installationDirectory.length > 2048 || /[\u0000-\u001f\u007f,\\]/.test(expected.installationDirectory)
      || !model || Object.getPrototypeOf(model) !== Object.prototype) fail();
  const raw = JSON.stringify(model);
  if (Buffer.byteLength(raw) > 262144) fail();
  const job = identityJobPlan(raw, expected.mode, expected.image);
  const name = 'mve-identity-storage-' + expected.installationId + '-' + expected.mode;
  const service = model.services[job.service];
  const modelSha256 = hash(JSON.stringify({ model, expected: Object.fromEntries(baseKeys.map(key => [key, expected[key]])) }));
  if (job.project !== expected.project || job.reference !== expected.reference || job.network !== expected.project + '_default'
      || service.build != null || service.container_name !== name
      || service.labels?.['ai.milvago.installation.id'] !== expected.installationId
      || service.labels?.['ai.milvago.install.owner'] !== expected.installationId
      || ![268435456, '268435456'].includes(service.memswap_limit)
      || (bound && expected.modelSha256 !== modelSha256)) fail();
  const volume = model.volumes[job.volumeKey];
  if (volume.labels?.['ai.milvago.installation.id'] !== expected.installationId) fail();
  return { job, raw, name, modelSha256 };
}

// The hash binds later checks and the private frame to this model and context.
// It is public admission metadata, not an independent recovery authority.
export function planIdentityStorageInstallation(model, expected) {
  try {
    const { job, name, modelSha256 } = plan(model, expected, false);
    return Object.freeze({ service: job.service, name, network: job.network, volume: job.volume, instance: job.instance, modelSha256 });
  } catch { fail(); }
}

export function verifyIdentityStorageInstallation(input, expected, phase) {
  try {
    if (!object(input, ['model', 'containers', 'volumes']) || !['created', 'completed'].includes(phase)
        || !Array.isArray(input.containers) || input.containers.length !== 1
        || !Array.isArray(input.volumes) || input.volumes.length !== 1) fail();
    const { job, name } = plan(input.model, expected, true), row = input.containers[0];
    verifyIdentityJob(row, job, row.Id, phase);
    verifyIdentityStateVolume(input.volumes[0], job);
    const mounts = row.HostConfig.Mounts ?? [];
    if (!Array.isArray(mounts) || mounts.length > 1 || (!mounts.length && !row.HostConfig.Binds?.length)) fail();
    if (mounts.length) {
      const mount = mounts[0], options = mount.VolumeOptions ?? {};
      if (!mount || Object.keys(mount).some(key => !['Type', 'Source', 'Target', 'ReadOnly', 'Consistency', 'VolumeOptions'].includes(key))
          || mount.Type !== 'volume' || mount.Source !== job.volume || mount.Target !== '/state' || mount.ReadOnly
          || (mount.Consistency && mount.Consistency !== 'default')
          || !options || typeof options !== 'object' || Array.isArray(options)
          || Object.keys(options).some(key => !['NoCopy', 'Subpath', 'Labels', 'DriverConfig'].includes(key))
          || options.NoCopy || options.Subpath || options.DriverConfig || Object.keys(options.Labels ?? {}).length) fail();
    }
    for (const [key, value] of Object.entries({
      'ai.milvago.installation.id': expected.installationId, 'ai.milvago.install.owner': expected.installationId,
      'com.docker.compose.project.working_dir': expected.installationDirectory,
    })) if (row.Config.Labels[key] !== value) fail();
    if (row.Name !== '/' + name || input.volumes[0].Labels?.['ai.milvago.installation.id'] !== expected.installationId
        || row.HostConfig.MemorySwap !== 268435456 || row.HostConfig.AutoRemove !== false || row.HostConfig.PublishAllPorts !== false
        || row.State.Paused !== false || row.State.Error !== '' || row.HostConfig.RestartPolicy.MaximumRetryCount !== 0
        || row.HostConfig.UTSMode !== '' || row.HostConfig.IpcMode !== 'private'
        || !['', 'private'].includes(row.HostConfig.CgroupnsMode)
        || ['Dns', 'DnsOptions', 'DnsSearch', 'Links'].some(key => row.HostConfig[key]?.length)
        || Object.keys(row.Config.Volumes ?? {}).length || row.Config.Healthcheck
        || Object.values(row.NetworkSettings.Ports ?? {}).some(value => value !== null)) fail();
    const fixed = ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt', 'HOME=/nonexistent', 'TMPDIR=/scratch', ...job.environment];
    if (row.Config.Env.length !== fixed.length || row.Config.Env.some(value => !fixed.includes(value))) fail();
    return Object.freeze({ id: row.Id, completed: phase === 'completed' });
  } catch { fail(); }
}

export function identityStorageInstallationInput(model, expected) {
  try {
    const { raw } = plan(model, expected, true);
    return identityStoragePrivateInput(raw, expected.mode === 'install');
  } catch { fail(); }
}

async function main() {
  const operation = process.argv[2];
  if (process.argv.length !== 3 || !['plan', 'coordinates', 'created', 'completed', 'input'].includes(operation) || process.stdin.isTTY) fail();
  const chunks = []; let size = 0, output;
  const timer = setTimeout(() => process.stdin.destroy(Error(message)), 30000); timer.unref();
  try {
    for await (const chunk of process.stdin) { size += chunk.length; if (size > 1048576) fail(); chunks.push(chunk); }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size)));
    const expected = {
      image: process.env.MILVAGO_IDENTITY_STORAGE_IMAGE, reference: process.env.MILVAGO_IDENTITY_STORAGE_REFERENCE,
      mode: process.env.MILVAGO_IDENTITY_STORAGE_MODE, project: process.env.MILVAGO_INSTALL_PROJECT,
      installationId: process.env.MILVAGO_INSTALLATION_ID, installationDirectory: process.env.MILVAGO_INSTALL_DIRECTORY,
      ...(!['plan', 'coordinates'].includes(operation) ? { modelSha256: process.env.MILVAGO_IDENTITY_STORAGE_MODEL } : {}),
    };
    const result = ['plan', 'coordinates'].includes(operation) ? planIdentityStorageInstallation(value, expected)
      : operation === 'input' ? identityStorageInstallationInput(value, expected)
      : verifyIdentityStorageInstallation(value, expected, operation);
    // Every coordinate is constrained by the placement checks to a single line.
    // No shell JSON parser and no private model or credential reaches this frame.
    output = operation === 'coordinates'
      ? Buffer.from(['MILVAGO-IDENTITY-STORAGE/1', result.service, result.name, result.network,
        result.volume, result.instance, result.modelSha256].join('\n') + '\n')
      : Buffer.isBuffer(result) ? result : Buffer.from(JSON.stringify(result) + '\n');
    await new Promise((done, reject) => process.stdout.write(output, error => error ? reject(error) : done()));
  } finally { clearTimeout(timer); output?.fill(0); for (const chunk of chunks) chunk.fill(0); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.stdout.on('error', () => { process.exitCode = 1; });
  try { await main(); } catch { process.stderr.write(message + '\n'); process.exitCode = 1; }
}
