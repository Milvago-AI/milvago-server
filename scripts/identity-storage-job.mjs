import { spawnSync } from 'node:child_process';
import { attachRecordedDockerJob, runRecordedDockerJob } from './recorded-docker-job.mjs';
import { identityStoragePlacement, identityStoragePrivateInput } from './identity-storage-model.mjs';
import { backupComposeArguments } from './backup-authentication.mjs';

const message = 'Identity storage job did not complete; keep traffic closed.';
const fail = () => { throw new Error(message); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const digest = value => typeof value === 'string' && /^sha256:[a-f0-9]{64}$/.test(value) && !/^sha256:0+$/.test(value);
const cidValue = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const ready = Buffer.from('{"identity_storage":"ready"}\n');

function environment(service) {
  return Object.entries(service.environment).map(([key, value]) => key + '=' + value);
}

export function identityJobPlan(raw, mode, image) {
  try {
    if (!['install', 'check'].includes(mode) || !digest(image)) fail();
    identityStoragePlacement(raw, mode === 'install');
    const model = JSON.parse(raw), service = mode === 'install' ? 'identity-storage-install' : 'identity-storage';
    if (typeof model.name !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(model.name)) fail();
    const job = model.services[service], networks = Object.keys(job.networks ?? {});
    if (networks.length !== 1 || !object(model.networks)) fail();
    const network = model.networks[networks[0]];
    if (!object(network) || network.external || typeof network.name !== 'string'
        || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(network.name)) fail();
    for (const name of ['database', 'identity-database']) {
      if (JSON.stringify(Object.keys(model.services[name].networks ?? {})) !== JSON.stringify(networks)) fail();
    }
    return Object.freeze({ project: model.name, service, mode, image, reference: job.image,
      network: network.name, volume: model.volumes[job.volumes[0].source].name, volumeKey: job.volumes[0].source,
      instance: job.environment.MILVAGO_IDENTITY_INSTANCE, environment: Object.freeze(environment(job)) });
  } catch { fail(); }
}

export function verifyIdentityStateVolume(volume, plan) {
  if (!object(volume) || volume.Name !== plan.volume || volume.Driver !== 'local' || volume.Scope !== 'local'
      || (volume.Options != null && (!object(volume.Options) || Object.keys(volume.Options).length))
      || volume.Labels?.['com.docker.compose.project'] !== plan.project
      || volume.Labels?.['com.docker.compose.volume'] !== plan.volumeKey) fail();
  return true;
}

function owned(row, plan, cid) {
  return object(row) && row.Id === cid && row.Image === plan.image && object(row.Config)
    && row.Config.User === '65532:65532' && object(row.Config.Labels)
    && row.Config.Labels['com.docker.compose.project'] === plan.project
    && row.Config.Labels['com.docker.compose.service'] === plan.service;
}

export function verifyIdentityJob(row, plan, cid, phase = 'created') {
  try {
    if (!['created', 'completed', 'stopped'].includes(phase) || !cidValue(cid) || !owned(row, plan, cid)) fail();
    const config = row.Config, host = row.HostConfig, state = row.State;
    if (!object(host) || !object(state) || host.Privileged || !host.ReadonlyRootfs
        || JSON.stringify(host.CapDrop) !== '["ALL"]' || host.CapAdd?.length
        || !Array.isArray(host.SecurityOpt) || host.SecurityOpt.length !== 1
        || !['no-new-privileges', 'no-new-privileges:true'].includes(host.SecurityOpt[0])
        || host.LogConfig?.Type !== 'none' || host.RestartPolicy?.Name !== 'no'
        || host.NetworkMode !== plan.network || host.NanoCpus !== 1000000000 || host.Memory !== 268435456 || host.PidsLimit !== 64
        || config.OpenStdin !== true || config.Tty || config.StdinOnce
        || JSON.stringify(config.Entrypoint) !== '["/usr/local/bin/node","/usr/local/lib/milvago/identity-storage-controller.mjs"]'
        || JSON.stringify(config.Cmd) !== JSON.stringify([plan.mode])
        || host.PortBindings && Object.keys(host.PortBindings).length
        || (host.Binds?.length && JSON.stringify(host.Binds) !== JSON.stringify([plan.volume + ':/state:rw']))
        || host.Devices?.length || host.DeviceRequests?.length || host.VolumesFrom?.length
        || host.PidMode || host.IpcMode === 'host' || host.ExtraHosts?.length) fail();
    const allowed = ['PATH', 'SSL_CERT_FILE', 'HOME', 'TMPDIR', ...plan.environment.map(value => value.split('=')[0])];
    if (!Array.isArray(config.Env) || config.Env.some(value => typeof value !== 'string' || !allowed.includes(value.split('=')[0]))
        || new Set(config.Env.map(value => value.split('=')[0])).size !== config.Env.length
        || plan.environment.some(value => !config.Env.includes(value))
        || !config.Env.includes('HOME=/nonexistent') || !config.Env.includes('TMPDIR=/scratch')) fail();
    if (!Array.isArray(row.Mounts) || row.Mounts.length !== 1 || row.Mounts[0].Type !== 'volume'
        || row.Mounts[0].Name !== plan.volume || row.Mounts[0].Destination !== '/state' || row.Mounts[0].RW !== true
        || JSON.stringify(host.Tmpfs) !== '{"/scratch":"rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700"}') fail();
    if (!Array.isArray(host.Ulimits) || host.Ulimits.length !== 2
        || !host.Ulimits.some(x => x.Name === 'core' && x.Soft === 0 && x.Hard === 0)
        || !host.Ulimits.some(x => x.Name === 'fsize' && x.Soft === 1048576 && x.Hard === 1048576)) fail();
    if (!object(row.NetworkSettings?.Networks) || JSON.stringify(Object.keys(row.NetworkSettings.Networks)) !== JSON.stringify([plan.network])
        || state.Running || state.Pid !== 0 || state.Restarting || state.Dead || state.OOMKilled
        || state.Status !== (phase === 'created' ? 'created' : 'exited')
        || (phase === 'stopped' ? !Number.isInteger(state.ExitCode) || state.ExitCode < 0 || state.ExitCode > 255 : state.ExitCode !== 0)) fail();
    return true;
  } catch { fail(); }
}

export function attachIdentityJob(cid, input, signal) {
  return attachRecordedDockerJob(cid, input, signal, { message, timeoutMs: 1860000,
    maxOutputBytes: 4096, acceptOutput: bytes => bytes.equals(ready) });
}

// image must already have been authenticated by the production installer, or
// explicitly built from the selected source tree for local development.
export async function runIdentityStorageJob({ composeArgs, rawModel, mode, image, lockDirectory,
  run = spawnSync, attach = attachIdentityJob, signal }) {
  let input;
  try {
    composeArgs = backupComposeArguments(composeArgs);
    const plan = identityJobPlan(rawModel, mode, image);
    input = identityStoragePrivateInput(rawModel, mode === 'install');
    const compose = args => ['compose', ...composeArgs, ...args];
    await runRecordedDockerJob({ receiptName: 'identity-job',
      identity: { project: plan.project, service: plan.service, instance: plan.instance },
      image, reference: plan.reference, input, lockDirectory, run, attach, signal, errorMessage: message,
      beforeCreate: ({ command, inspect }) => {
        const previous = command(compose(['ps', '--all', '--quiet', plan.service])).trim();
        if (previous) {
          if (!cidValue(previous)) fail();
          verifyIdentityJob(inspect(previous), plan, previous, 'stopped');
        }
      },
      create: ({ command }) => {
        command(compose(['create', '--force-recreate', '--no-build', '--pull', 'never', plan.service]));
        return command(compose(['ps', '--all', '--quiet', plan.service])).trim();
      },
      afterCreate: ({ command }) => {
        const volumes = JSON.parse(command(['volume', 'inspect', plan.volume]));
        if (!Array.isArray(volumes) || volumes.length !== 1) fail();
        verifyIdentityStateVolume(volumes[0], plan);
      },
      verify: (row, cid, phase) => verifyIdentityJob(row, plan, cid, phase),
      owns: (row, cid) => owned(row, plan, cid), acceptOutput: bytes => bytes.equals(ready) });
    return Object.freeze({ completed: true });
  } catch (cause) {
    const error = new Error(message);
    if (cause?.retainStartupLock) error.retainStartupLock = true;
    throw error;
  } finally { input?.fill(0); }
}
