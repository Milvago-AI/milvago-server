import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';
import { admitPublicIdentityImage, planPublicIdentityInstallation, publicIdentityInstallationInput,
  verifyPublicIdentityInstallation } from './identity-install-input.mjs';

const reference = 'registry.example.invalid/milvago/identity:1.2.3@sha256:' + 'd'.repeat(64);
const base = () => ({ reference, source_commit: 'a'.repeat(40), version: '1.2.3' });
const expected = () => ({ ...base(), image: 'sha256:' + 'e'.repeat(64), mode: 'install', nonce: '1'.repeat(64) });
const cid = 'f'.repeat(64);
const env = ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt', 'HOME=/nonexistent', 'TMPDIR=/scratch'];
function image() {
  return { Id: expected().image, Os: 'linux', Architecture: 'amd64', Config: { User: '65532:65532', WorkingDir: '/home/nonroot', Env: [...env],
    Entrypoint: ['/usr/local/bin/node', '/usr/local/lib/milvago/identity-storage-controller.mjs'], Cmd: ['check'],
    Labels: { 'org.opencontainers.image.revision': base().source_commit, 'org.opencontainers.image.version': base().version,
      'io.milvago.identity.postgresql-version': '19.0-2.pgdg13+1' } } };
}
function fixture() {
  const model = independentIdentityModel();
  model.networks = { default: { name: model.name + '_default' } };
  for (const name of ['database', 'identity-database', 'identity-storage', 'identity-storage-install']) model.services[name].networks = { default: {} };
  for (const name of ['identity-storage', 'identity-storage-install']) Object.assign(model.services[name], { image: reference, memswap_limit: 268435456 });
  const context = expected(), plan = planPublicIdentityInstallation(model, context);
  const bound = { ...context, model_sha256: plan.model_sha256 };
  const row = { Id: cid, Name: '/mvb-' + context.nonce, Image: context.image,
    Config: { ...structuredClone(image().Config), Cmd: ['install'], OpenStdin: true, StdinOnce: false, Tty: false,
      Env: [...env, ...Object.entries(model.services['identity-storage-install'].environment).map(([key, value]) => key + '=' + value)],
      Labels: { 'ai.milvago.install.owner': context.nonce, 'com.docker.compose.project': plan.project, 'com.docker.compose.service': plan.service } },
    HostConfig: { Privileged: false, ReadonlyRootfs: true, CapDrop: ['ALL'], CapAdd: null, SecurityOpt: ['no-new-privileges'],
      LogConfig: { Type: 'none' }, RestartPolicy: { Name: 'no', MaximumRetryCount: 0 }, NetworkMode: plan.network,
      NanoCpus: 1000000000, Memory: 268435456, MemorySwap: 268435456, PidsLimit: 64, AutoRemove: false, PublishAllPorts: false,
      PortBindings: {}, Binds: null, Mounts: [{ Type: 'volume', Source: plan.volume, Target: '/state' }],
      Devices: [], DeviceRequests: null, VolumesFrom: null, PidMode: '', IpcMode: 'private', UTSMode: '', CgroupnsMode: 'private', ExtraHosts: null,
      Tmpfs: { '/scratch': 'rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700' },
      Ulimits: [{ Name: 'core', Soft: 0, Hard: 0 }, { Name: 'fsize', Soft: 1048576, Hard: 1048576 }] },
    Mounts: [{ Type: 'volume', Name: plan.volume, Destination: '/state', RW: true }],
    State: { Running: false, Pid: 0, Restarting: false, Dead: false, OOMKilled: false, Paused: false, Error: '', Status: 'created', ExitCode: 0 },
    NetworkSettings: { Networks: { [plan.network]: {} }, Ports: {} } };
  const volume = { Name: plan.volume, Driver: 'local', Scope: 'local', Options: null,
    Labels: { 'com.docker.compose.project': plan.project, 'com.docker.compose.volume': plan.volumeKey } };
  return { model, context, plan, bound, row, input: { model, containers: [row], volumes: [volume] } };
}

test('identity OCI admission checks the signed runtime configuration without running it', () => {
  assert.deepEqual(admitPublicIdentityImage([image()], base()), { image: expected().image });
  for (const change of [row => { row.Config.User = '0'; }, row => { row.Config.Entrypoint = ['/bin/sh']; },
    row => { row.Config.Env.push('NODE_OPTIONS=--inspect'); }, row => { row.Config.Env[0] = 'PATH=/untrusted'; },
    row => { row.Config.Env[1] = row.Config.Env[0]; }, row => { row.Config.Labels['org.opencontainers.image.revision'] = 'b'.repeat(40); },
    row => { row.Config.Labels['io.milvago.identity.postgresql-version'] = '18.6-1.pgdg13+2'; },
    row => { row.Config.Cmd = ['install']; }, row => { row.Config.Healthcheck = {}; }, row => { row.Config.Volumes = { '/host': {} }; },
    row => { row.Config.OnBuild = {}; }, row => { row.Config.Volumes = 'image/png'; }, row => { row.Architecture = 'arm64'; }]) {
    const row = image(); change(row); assert.throws(() => admitPublicIdentityImage([row], base()));
  }
});

test('public plan bounds the managed engine, image and private coordinates before creation', () => {
  const f = fixture();
  assert.equal(f.plan.service, 'identity-storage-install');
  assert.equal(f.plan.instance, 'a'.repeat(64));
  assert.ok(!JSON.stringify(f.plan).includes('b'.repeat(64)));
  for (const change of [model => { model.services['identity-storage'].image = 'latest'; },
    model => { model.services['identity-storage-install'].build = { context: '.' }; },
    model => { model.services['identity-storage'].memswap_limit = -1; },
    model => { model.services['identity-database'].image = model.services.database.image.replace('19.0', '18.7'); },
    model => { model.services['identity-database'].environment.POSTGRES_PASSWORD = 'b'.repeat(64); }]) {
    const model = structuredClone(f.model); change(model); assert.throws(() => planPublicIdentityInstallation(model, f.context));
  }
});

test('private input remains bound to the complete model, nonce, mode and actual image', () => {
  const f = fixture(), bytes = publicIdentityInstallationInput(f.model, f.bound), body = JSON.parse(bytes);
  assert.equal(body.instance, f.plan.instance);
  assert.equal(new URL(body.source_url).hostname, 'database');
  assert.equal(new URL(body.target_url).hostname, 'identity-database');
  assert.equal(new URL(body.source_url).password, 'b'.repeat(64));
  assert.equal(new URL(body.target_url).password, 'c'.repeat(64));
  bytes.fill(0);
  for (const context of [f.context, { ...f.bound, nonce: '2'.repeat(64) }, { ...f.bound, mode: 'check' },
    { ...f.bound, image: 'sha256:' + '2'.repeat(64) }, { ...f.bound, model_sha256: '0'.repeat(64) }]) {
    assert.throws(() => publicIdentityInstallationInput(f.model, context));
  }
  const model = structuredClone(f.model); model.services.database.environment.POSTGRES_PASSWORD = '2'.repeat(64);
  assert.throws(() => publicIdentityInstallationInput(model, f.bound));
});

test('created and completed jobs require the exact recorded CID and namespace', () => {
  const f = fixture();
  assert.deepEqual(verifyPublicIdentityInstallation(f.input, f.bound, cid, 'created'), { id: cid, completed: false });
  f.row.State.Status = 'exited';
  assert.deepEqual(verifyPublicIdentityInstallation(f.input, f.bound, cid, 'completed'), { id: cid, completed: true });
  assert.throws(() => verifyPublicIdentityInstallation(f.input, f.bound, '2'.repeat(64), 'completed'));
});

test('ownership, mounts, process state and confinement drift refuse without private diagnostics', () => {
  for (const change of [value => { value.containers[0].Name = '/other'; },
    value => { value.containers[0].Config.Labels['ai.milvago.install.owner'] = '2'.repeat(64); },
    value => { value.containers[0].State.Running = true; }, value => { value.containers[0].HostConfig.MemorySwap = -1; },
    value => { value.containers[0].HostConfig.Mounts[0].VolumeOptions = { Subpath: 'other' }; },
    value => { value.containers[0].HostConfig.Mounts[0].VolumeOptions = { DriverConfig: { Name: 'local' } }; },
    value => { value.containers[0].HostConfig.Dns = ['192.0.2.1']; }, value => { value.volumes[0].Options = { device: '/host' }; },
    value => { value.containers[0].HostConfig.CapAdd = ['SYS_ADMIN']; }, value => { value.containers[0].Config.Env.push('EXTRA=synthetic-private-marker'); }]) {
    const f = fixture(); change(f.input);
    assert.throws(() => verifyPublicIdentityInstallation(f.input, f.bound, cid, 'created'), error => !String(error).includes('synthetic-private-marker'));
  }
});

test('real admission CLI emits only a bounded public plan and rejects media or oversized input', () => {
  const f = fixture();
  const run = (input, args = ['plan']) => spawnSync(process.execPath, [fileURLToPath(new URL('identity-install-input.mjs', import.meta.url)), ...args], {
    input, encoding: 'utf8', timeout: 5000, maxBuffer: 32768,
    env: { HOME: process.env.HOME, TMPDIR: process.env.TMPDIR, PATH: '/unavailable',
      MILVAGO_IDENTITY_REFERENCE: f.context.reference, MILVAGO_IDENTITY_SOURCE_COMMIT: f.context.source_commit,
      MILVAGO_IDENTITY_VERSION: f.context.version, MILVAGO_IDENTITY_IMAGE_ID: f.context.image,
      MILVAGO_IDENTITY_MODE: f.context.mode, MILVAGO_IDENTITY_NONCE: f.context.nonce } });
  const valid = run(JSON.stringify(f.model));
  assert.equal(valid.status, 0, valid.stderr);
  assert.equal(valid.stdout, ['MILVAGO-PUBLIC-IDENTITY/1', f.plan.project, f.plan.service, f.plan.network,
    f.plan.volume, f.plan.volumeKey, f.plan.instance, f.plan.model_sha256].join('\n') + '\n');
  for (const input of [Buffer.from([137, 80, 78, 71]), 'x'.repeat(1048577), '[]', '{"unexpected":"synthetic-private-marker"}']) {
    const result = run(input); assert.notEqual(result.status, 0); assert.equal(result.stdout, '');
    assert.ok(!result.stderr.includes('synthetic-private-marker'));
  }
  assert.notEqual(run(JSON.stringify(f.model), ['plan', '--unexpected']).status, 0);
});
