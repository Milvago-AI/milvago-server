import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { validateIdentityRelease } from './backup-release.mjs';
import { identityJobPlan, verifyIdentityJob, verifyIdentityStateVolume } from './identity-storage-job.mjs';
import { identityStoragePrivateInput } from './identity-storage-model.mjs';

const fail = () => { throw new Error('Public identity installation admission failed; keep traffic closed.'); };
const record = value => value !== null && Object.getPrototypeOf(value) === Object.prototype;
const keys = (value, names) => record(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const imageID = value => typeof value === 'string' && value.startsWith('sha256:') && digest(value.slice(7));
const emptyList = value => value == null || Array.isArray(value) && value.length === 0;
const emptyRecord = value => value == null || record(value) && Object.keys(value).length === 0;
const fields = ['reference', 'source_commit', 'version', 'image', 'mode', 'nonce'];
const environment = ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt', 'HOME=/nonexistent', 'TMPDIR=/scratch'];
const postgres = 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b';

// The caller authenticates this immutable reference before using any helper.
// Deriving its repository here checks syntax; it does not establish authority.
function release(reference, source_commit, version) {
  if (typeof reference !== 'string' || typeof version !== 'string') fail();
  const suffix = ':' + version + '@sha256:';
  const offset = reference.lastIndexOf(suffix);
  if (offset <= 0) fail();
  return validateIdentityRelease({ image: reference, source_commit }, { repository: reference.slice(0, offset), tag: version, source_commit });
}

export function admitPublicIdentityImage(rows, expected) {
  try {
    if (!keys(expected, ['reference', 'source_commit', 'version']) || !Array.isArray(rows) || rows.length !== 1) fail();
    release(expected.reference, expected.source_commit, expected.version);
    const row = rows[0], config = row?.Config;
    if (!record(row) || !imageID(row.Id) || row.Os !== 'linux' || row.Architecture !== 'amd64' || !record(config)
      || config.User !== '65532:65532' || config.WorkingDir !== '/home/nonroot'
      || JSON.stringify(config.Entrypoint) !== '["/usr/local/bin/node","/usr/local/lib/milvago/identity-storage-controller.mjs"]'
      || JSON.stringify(config.Cmd) !== '["check"]' || !emptyList(config.OnBuild) || !emptyList(config.Shell) || config.Healthcheck != null
      || !emptyRecord(config.Volumes) || !Array.isArray(config.Env) || config.Env.length !== environment.length
      || new Set(config.Env).size !== environment.length || config.Env.some(value => !environment.includes(value))
      || config.Labels?.['org.opencontainers.image.revision'] !== expected.source_commit
      || config.Labels?.['org.opencontainers.image.version'] !== expected.version
      || config.Labels?.['io.milvago.identity.postgresql-version'] !== '18.7-1.pgdg13+2') fail();
    return Object.freeze({ image: row.Id });
  } catch { fail(); }
}

function plan(model, expected, bound) {
  if (!keys(expected, [...fields, ...(bound ? ['model_sha256'] : [])]) || !record(model)
    || !imageID(expected.image) || !digest(expected.nonce) || !['install', 'check'].includes(expected.mode)) fail();
  release(expected.reference, expected.source_commit, expected.version);
  const raw = JSON.stringify(model);
  if (Buffer.byteLength(raw) > 262144) fail();
  const job = identityJobPlan(raw, expected.mode, expected.image);
  for (const name of ['identity-storage', 'identity-storage-install']) {
    const service = model.services[name];
    if (service.image !== expected.reference || service.build != null || service.entrypoint != null
      || ![268435456, '268435456'].includes(service.memswap_limit)) fail();
  }
  if (model.services.database.image !== postgres || model.services['identity-database'].image !== postgres) fail();
  const model_sha256 = createHash('sha256').update(JSON.stringify({ model,
    expected: Object.fromEntries(fields.map(name => [name, expected[name]])) })).digest('hex');
  if (bound && expected.model_sha256 !== model_sha256) fail();
  return { job, raw, model_sha256 };
}

export function planPublicIdentityInstallation(model, expected) {
  try {
    const { job, model_sha256 } = plan(model, expected, false);
    // Validate private coordinates before any container creation, without
    // retaining or returning credentials in public admission metadata.
    const input = identityStoragePrivateInput(JSON.stringify(model), expected.mode === 'install');
    input.fill(0);
    return Object.freeze({ project: job.project, service: job.service, network: job.network,
      volume: job.volume, volumeKey: job.volumeKey, instance: job.instance, model_sha256 });
  } catch { fail(); }
}

export function publicIdentityInstallationInput(model, expected) {
  try {
    const { raw } = plan(model, expected, true);
    return identityStoragePrivateInput(raw, expected.mode === 'install');
  } catch { fail(); }
}

export function verifyPublicIdentityInstallation(input, expected, cid, phase) {
  try {
    if (!keys(input, ['model', 'containers', 'volumes']) || !['created', 'completed'].includes(phase) || !digest(cid)
      || !Array.isArray(input.containers) || input.containers.length !== 1 || !Array.isArray(input.volumes) || input.volumes.length !== 1) fail();
    const { job } = plan(input.model, expected, true), row = input.containers[0];
    verifyIdentityJob(row, job, cid, phase);
    verifyIdentityStateVolume(input.volumes[0], job);
    const host = row.HostConfig, config = row.Config, mounts = host.Mounts ?? [];
    if (row.Name !== '/mvb-' + expected.nonce || config.Labels['ai.milvago.install.owner'] !== expected.nonce
      || config.WorkingDir !== '/home/nonroot' || config.Healthcheck != null || !emptyRecord(config.Volumes)
      || host.MemorySwap !== 268435456 || host.AutoRemove !== false || host.PublishAllPorts !== false
      || host.RestartPolicy.MaximumRetryCount !== 0 || host.UTSMode !== '' || host.IpcMode !== 'private'
      || !['', 'private'].includes(host.CgroupnsMode) || !emptyRecord(host.Sysctls)
      || ['Dns', 'DnsOptions', 'DnsSearch', 'Links'].some(name => host[name]?.length)
      || row.State.Paused !== false || row.State.Error !== ''
      || !Array.isArray(mounts) || mounts.length > 1 || !mounts.length && !host.Binds?.length
      || config.Env.length !== environment.length + job.environment.length
      || config.Env.some(value => ![...environment, ...job.environment].includes(value))
      || Object.values(row.NetworkSettings.Ports ?? {}).some(value => value !== null)) fail();
    if (mounts.length) {
      const mount = mounts[0], options = mount.VolumeOptions ?? {};
      if (!record(mount) || Object.keys(mount).some(name => !['Type', 'Source', 'Target', 'ReadOnly', 'Consistency', 'VolumeOptions'].includes(name))
        || mount.Type !== 'volume' || mount.Source !== job.volume || mount.Target !== '/state' || mount.ReadOnly
        || mount.Consistency && mount.Consistency !== 'default' || !record(options)
        || Object.keys(options).some(name => !['NoCopy', 'Subpath', 'Labels', 'DriverConfig'].includes(name))
        || options.NoCopy || options.Subpath || options.DriverConfig || Object.keys(options.Labels ?? {}).length) fail();
    }
    return Object.freeze({ id: cid, completed: phase === 'completed' });
  } catch { fail(); }
}

async function main() {
  const operation = process.argv[2];
  if (process.argv.length !== 3 || !['image', 'plan', 'input', 'created', 'completed'].includes(operation) || process.stdin.isTTY) fail();
  const parts = []; let bytes = 0, output;
  const timer = setTimeout(() => process.stdin.destroy(Error('Identity admission input unavailable.')), 30000); timer.unref();
  try {
    for await (const part of process.stdin) { bytes += part.length; if (bytes > 1048576) fail(); parts.push(part); }
    const input = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts, bytes)));
    const expected = { reference: process.env.MILVAGO_IDENTITY_REFERENCE, source_commit: process.env.MILVAGO_IDENTITY_SOURCE_COMMIT,
      version: process.env.MILVAGO_IDENTITY_VERSION };
    if (operation !== 'image') Object.assign(expected, { image: process.env.MILVAGO_IDENTITY_IMAGE_ID,
      mode: process.env.MILVAGO_IDENTITY_MODE, nonce: process.env.MILVAGO_IDENTITY_NONCE });
    if (!['image', 'plan'].includes(operation)) expected.model_sha256 = process.env.MILVAGO_IDENTITY_MODEL_SHA256;
    const result = operation === 'image' ? admitPublicIdentityImage(input, expected)
      : operation === 'plan' ? planPublicIdentityInstallation(input, expected)
      : operation === 'input' ? publicIdentityInstallationInput(input, expected)
      : verifyPublicIdentityInstallation(input, expected, process.env.MILVAGO_IDENTITY_CID, operation);
    output = operation === 'plan' ? Buffer.from(['MILVAGO-PUBLIC-IDENTITY/1', result.project, result.service, result.network,
      result.volume, result.volumeKey, result.instance, result.model_sha256].join('\n') + '\n')
      : Buffer.isBuffer(result) ? result : Buffer.from(JSON.stringify(result) + '\n');
    await new Promise((done, reject) => process.stdout.write(output, error => error ? reject(error) : done()));
  } finally { clearTimeout(timer); output?.fill(0); for (const part of parts) part.fill(0); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.stdout.on('error', () => { process.exitCode = 1; });
  try { await main(); } catch { process.stderr.write('Public identity installation admission failed; keep traffic closed.\n'); process.exitCode = 1; }
}
