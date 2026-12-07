import { postgresNativeJobPlan } from './postgres-native-job.mjs';

export function postgresNativeFixture(operation = 'install-postgres-support', { project = 'fixture', image = 'sha256:' + 'e'.repeat(64), nonce = 'b'.repeat(64), bundleDigest = 'a'.repeat(64) } = {}) {
  const cid = 'f'.repeat(64);
  const plan = postgresNativeJobPlan({ project, image, operation, nonce,
    bundleDigest: operation === 'postgres-support-digest' ? undefined : bundleDigest });
  const row = { Id: cid, Image: image,
    Config: { User: '999:999', Labels: { ...plan.labels }, OpenStdin: true, StdinOnce: true, Tty: false, StopTimeout: 15, WorkingDir: '/',
      Env: ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt'],
      Entrypoint: ['/milvago-backup'], Cmd: ['acknowledged-install', nonce, operation], Volumes: null },
    HostConfig: { Privileged: false, ReadonlyRootfs: true, CapDrop: ['ALL'], CapAdd: null, SecurityOpt: ['no-new-privileges'],
      LogConfig: { Type: 'none' }, RestartPolicy: { Name: 'no', MaximumRetryCount: 0 }, NetworkMode: 'none',
      NanoCpus: 500000000, Memory: 67108864, MemorySwap: 67108864, PidsLimit: 16, AutoRemove: false, PublishAllPorts: false,
      PortBindings: {}, Binds: null, Devices: [], DeviceRequests: null, VolumesFrom: null, PidMode: '', UTSMode: '',
      CgroupnsMode: 'private', IpcMode: 'none', ExtraHosts: null, Links: null, GroupAdd: null, Dns: [], DnsOptions: [], DnsSearch: [],
      Sysctls: null, Tmpfs: null,
      Ulimits: [{ Name: 'core', Soft: 0, Hard: 0 }, { Name: 'fsize', Soft: 2097152, Hard: 2097152 }],
      Mounts: plan.volume ? [{ Type: 'volume', Source: plan.volume, Target: '/var/lib/milvago/postgres-support/extension',
        ReadOnly: plan.readOnly, VolumeOptions: plan.readOnly ? { NoCopy: true } : {} }] : [] },
    Mounts: plan.volume ? [{ Type: 'volume', Name: plan.volume, Driver: 'local',
      Destination: '/var/lib/milvago/postgres-support/extension', RW: !plan.readOnly }] : [],
    NetworkSettings: { Networks: { none: {} } },
    State: { Running: false, Pid: 0, Restarting: false, Paused: false, Dead: false, OOMKilled: false, Status: 'created', ExitCode: 0 } };
  const volume = { Name: plan.volume, Driver: 'local', Scope: 'local', Options: null, Labels: {
    'com.docker.compose.project': plan.project, 'com.docker.compose.volume': plan.service, 'ai.milvago.postgres-support': plan.bundleDigest } };
  return { plan, row, volume };
}
