import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { attachRecordedDockerJob, runRecordedDockerJob } from './recorded-docker-job.mjs';

const message = 'PostgreSQL native support did not complete; keep traffic closed.';
const fail = () => { throw new Error(message); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const environment = Object.freeze(['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt']);
const destination = '/var/lib/milvago/postgres-support/extension';
const service = 'postgres-native-support';
const operations = ['postgres-support-digest', 'install-postgres-support', 'check-postgres-support'];
const empty = value => value == null || (object(value) && Object.keys(value).length === 0);
const validProject = value => typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,62}$/.test(value);
function volumeName(project, bundleDigest) {
  if (!validProject(project) || !sha(bundleDigest)) fail();
  return project + '_postgres_native_' + bundleDigest;
}

export function postgresNativeJobPlan({ project, image, operation, bundleDigest, nonce }) {
  if (!validProject(project)
      || typeof image !== 'string' || !image.startsWith('sha256:') || !sha(image.slice(7))
      || !operations.includes(operation) || !sha(nonce)) fail();
  const hasVolume = operation !== 'postgres-support-digest';
  if (hasVolume ? !sha(bundleDigest) : bundleDigest !== undefined) fail();
  return Object.freeze({ project, image, operation, nonce, service,
    bundleDigest: hasVolume ? bundleDigest : 'digest',
    volume: hasVolume ? volumeName(project, bundleDigest) : null,
    readOnly: operation === 'check-postgres-support',
    labels: Object.freeze({ 'com.docker.compose.project': project, 'com.docker.compose.service': service,
      'ai.milvago.postgres-support': hasVolume ? bundleDigest : 'digest', 'ai.milvago.job.nonce': nonce }) });
}

export function verifyPostgresNativeVolume(volume, plan) {
  if (!plan.volume || !object(volume) || volume.Name !== plan.volume || volume.Driver !== 'local' || volume.Scope !== 'local'
      || !empty(volume.Options) || volume.Labels?.['com.docker.compose.project'] !== plan.project
      || volume.Labels?.['com.docker.compose.volume'] !== service
      || volume.Labels?.['ai.milvago.postgres-support'] !== plan.bundleDigest) fail();
  return true;
}

function owns(row, plan, cid) {
  return object(row) && sha(cid) && row.Id === cid && row.Image === plan.image && row.Config?.User === '999:999'
    && object(row.Config.Labels) && Object.entries(plan.labels).every(([key, value]) => row.Config.Labels[key] === value);
}

export function verifyPostgresNativeJob(row, plan, cid, phase = 'created') {
  try {
    if (!['created', 'completed', 'stopped'].includes(phase) || !owns(row, plan, cid)) fail();
    const config = row.Config, host = row.HostConfig, state = row.State;
    if (!object(host) || !object(state) || host.Privileged || !host.ReadonlyRootfs
        || JSON.stringify(host.CapDrop) !== '["ALL"]' || host.CapAdd?.length
        || !Array.isArray(host.SecurityOpt) || host.SecurityOpt.length !== 1
        || !['no-new-privileges', 'no-new-privileges:true'].includes(host.SecurityOpt[0])
        || host.LogConfig?.Type !== 'none' || host.RestartPolicy?.Name !== 'no' || host.RestartPolicy.MaximumRetryCount !== 0
        || host.NetworkMode !== 'none' || host.NanoCpus !== 500000000 || host.Memory !== 67108864
        || host.MemorySwap !== 67108864 || host.PidsLimit !== 16 || host.AutoRemove || host.PublishAllPorts
        || config.OpenStdin !== true || config.Tty || config.StdinOnce !== true || config.StopTimeout !== 15 || config.WorkingDir !== '/'
        || JSON.stringify(config.Entrypoint) !== '["/milvago-backup"]'
        || JSON.stringify(config.Cmd) !== JSON.stringify(['acknowledged-install', plan.nonce, plan.operation])
        || JSON.stringify(config.Env) !== JSON.stringify(environment) || !empty(config.Volumes)
        || !empty(host.PortBindings) || host.Binds?.length || host.Devices?.length || host.DeviceRequests?.length
        || host.VolumesFrom?.length || host.PidMode || host.UTSMode || host.CgroupnsMode !== 'private' || host.IpcMode !== 'none'
        || host.ExtraHosts?.length || host.Links?.length || host.GroupAdd?.length || host.Dns?.length
        || host.DnsOptions?.length || host.DnsSearch?.length || !empty(host.Sysctls) || !empty(host.Tmpfs)) fail();
    if (!Array.isArray(host.Ulimits) || host.Ulimits.length !== 2
        || !host.Ulimits.some(x => x.Name === 'core' && x.Soft === 0 && x.Hard === 0)
        || !host.Ulimits.some(x => x.Name === 'fsize' && x.Soft === 2097152 && x.Hard === 2097152)) fail();
    const mounts = host.Mounts ?? [];
    if (!Array.isArray(row.Mounts) || !Array.isArray(mounts) || row.Mounts.length !== (plan.volume ? 1 : 0)
        || mounts.length !== row.Mounts.length) fail();
    if (plan.volume) {
      const actual = row.Mounts[0], declared = mounts[0];
      if (actual.Type !== 'volume' || actual.Name !== plan.volume || actual.Driver !== 'local'
          || actual.Destination !== destination || actual.RW !== !plan.readOnly
          || declared.Type !== 'volume' || declared.Source !== plan.volume || declared.Target !== destination
          || Boolean(declared.ReadOnly) !== plan.readOnly
          || Boolean(declared.VolumeOptions?.NoCopy) !== plan.readOnly
          || declared.VolumeOptions?.DriverConfig || declared.VolumeOptions?.Labels
          || declared.BindOptions || declared.TmpfsOptions) fail();
    }
    if (!object(row.NetworkSettings?.Networks) || JSON.stringify(Object.keys(row.NetworkSettings.Networks)) !== '["none"]'
        || state.Running || state.Pid !== 0 || state.Restarting || state.Paused || state.Dead || state.OOMKilled
        || state.Status !== (phase === 'created' ? 'created' : 'exited')
        || (phase === 'stopped' ? !Number.isInteger(state.ExitCode) || state.ExitCode < 0 || state.ExitCode > 255 : state.ExitCode !== 0)) fail();
    return true;
  } catch { fail(); }
}

function createArguments(plan) {
  const args = ['create', '--pull=never', '--interactive', '--workdir=/', '--read-only', '--network=none', '--ipc=none', '--cgroupns=private',
    '--user=999:999', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--log-driver=none', '--restart=no', '--stop-timeout=15',
    '--memory=64m', '--memory-swap=64m', '--cpus=0.5', '--pids-limit=16', '--ulimit', 'core=0:0', '--ulimit', 'fsize=2097152:2097152'];
  for (const [key, value] of Object.entries(plan.labels)) args.push('--label', key + '=' + value);
  if (plan.volume) args.push('--mount', 'type=volume,source=' + plan.volume + ',target=' + destination
    + (plan.readOnly ? ',readonly,volume-nocopy' : ''));
  args.push('--entrypoint=/milvago-backup', plan.image, 'acknowledged-install', plan.nonce, plan.operation);
  return args;
}

function acceptedOutput(plan, bytes) {
  return plan.operation === 'postgres-support-digest' ? bytes.length === 65 && sha(bytes.subarray(0, 64).toString('utf8'))
    && bytes[64] === 10 : bytes.length === 0;
}

// The caller authenticates the image (production), or explicitly builds the
// selected source tree (local), and owns the enclosing installation/startup lock.
export async function runPostgresNativeJob({ project, image, operation, bundleDigest, lockDirectory, signal,
  run = spawnSync, attach, nonce = randomBytes(32).toString('hex') }) {
  let input;
  try {
    const plan = postgresNativeJobPlan({ project, image, operation, bundleDigest, nonce });
    const volume = command => {
      const values = JSON.parse(command(['volume', 'inspect', plan.volume]));
      if (!Array.isArray(values) || values.length !== 1) fail();
      verifyPostgresNativeVolume(values[0], plan);
    };
    input = Buffer.from('MILVAGO-INSTALL-ACK/1 ' + nonce + ' ' + operation + '\n');
    const result = await runRecordedDockerJob({ receiptName: 'postgres-native-job',
      identity: { project, service, operation, nonce, bundleDigest: plan.bundleDigest },
      image, reference: image, input, lockDirectory, run, signal, removeCompleted: true, errorMessage: message,
      attach: attach ?? ((cid, bytes, abort) => attachRecordedDockerJob(cid, bytes, abort,
        { message, timeoutMs: 30000, maxOutputBytes: 128, acceptOutput: bytes => acceptedOutput(plan, bytes) })),
      beforeCreate: ({ command }) => { if (plan.readOnly) volume(command); },
      create: ({ command }) => {
        if (plan.volume) {
          const existing = command(['volume', 'ls', '--quiet', '--filter', 'name=^' + plan.volume + '$']).trim();
          if (existing && existing !== plan.volume) fail();
          if (!existing) {
            if (plan.readOnly) fail();
            const created = command(['volume', 'create', '--driver=local', '--label', 'com.docker.compose.project=' + project,
              '--label', 'com.docker.compose.volume=' + service,
              '--label', 'ai.milvago.postgres-support=' + bundleDigest, plan.volume]).trim();
            if (created !== plan.volume) fail();
          }
          volume(command);
        }
        return command(createArguments(plan)).trim();
      },
      afterCreate: ({ command }) => { if (plan.volume) volume(command); },
      verify: (row, cid, phase) => verifyPostgresNativeJob(row, plan, cid, phase),
      owns: (row, cid) => owns(row, plan, cid), acceptOutput: bytes => acceptedOutput(plan, bytes) });
    return Object.freeze({ completed: true, bundleDigest: operation === 'postgres-support-digest'
      ? result.output.subarray(0, 64).toString('utf8') : bundleDigest, volume: plan.volume });
  } catch (cause) {
    const error = new Error(message);
    if (cause?.retainStartupLock) error.retainStartupLock = true;
    throw error;
  } finally { input?.fill(0); }
}

export async function preparePostgresNativeSupport(options) {
  const { bundleDigest } = await runPostgresNativeJob({ ...options, operation: 'postgres-support-digest', bundleDigest: undefined });
  await runPostgresNativeJob({ ...options, operation: 'install-postgres-support', bundleDigest });
  return runPostgresNativeJob({ ...options, operation: 'check-postgres-support', bundleDigest });
}

export function postgresNativeComposeOverlay({ project, bundleDigest }) {
  const volume = volumeName(project, bundleDigest);
  return JSON.stringify({ services: { database: { volumes: [{ type: 'volume', source: service,
    target: '/opt/milvago/postgres/extension', read_only: true, volume: { nocopy: true } }] } },
    volumes: { [service]: { external: true, name: volume } } }, null, 2) + '\n';
}
