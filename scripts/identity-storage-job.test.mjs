import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, lstat, mkdir, readdir, rm, writeFile, symlink, chmod } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { identityJobPlan, verifyIdentityJob, verifyIdentityStateVolume, runIdentityStorageJob } from './identity-storage-job.mjs';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';

const image = 'sha256:' + 'e'.repeat(64), cid = 'f'.repeat(64);
const ready = Buffer.from('{"identity_storage":"ready"}\n');
function fixture(mode = 'check') {
  const model = independentIdentityModel();
  model.networks = { data: { name: 'fixture-private-network' } };
  for (const name of ['database', 'identity-database', 'identity-storage', 'identity-storage-install']) model.services[name].networks = { data: null };
  const raw = JSON.stringify(model), plan = identityJobPlan(raw, mode, image);
  const row = { Id: cid, Image: image,
    Config: { User: '65532:65532', Labels: { 'com.docker.compose.project': plan.project, 'com.docker.compose.service': plan.service },
      Env: ['PATH=/usr/bin', 'HOME=/nonexistent', 'TMPDIR=/scratch', 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt', ...plan.environment],
      Entrypoint: ['/usr/local/bin/node', '/usr/local/lib/milvago/identity-storage-controller.mjs'], Cmd: [mode], OpenStdin: true, StdinOnce: false, Tty: false },
    HostConfig: { Privileged: false, ReadonlyRootfs: true, CapDrop: ['ALL'], CapAdd: null, SecurityOpt: ['no-new-privileges'],
      LogConfig: { Type: 'none' }, RestartPolicy: { Name: 'no' }, NetworkMode: plan.network, NanoCpus: 1000000000, Memory: 268435456, PidsLimit: 64,
      PortBindings: {}, Binds: null, Devices: [], DeviceRequests: null, VolumesFrom: null, PidMode: '', IpcMode: 'private', ExtraHosts: null,
      Tmpfs: { '/scratch': 'rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700' },
      Ulimits: [{ Name: 'core', Soft: 0, Hard: 0 }, { Name: 'fsize', Soft: 1048576, Hard: 1048576 }] },
    Mounts: [{ Type: 'volume', Name: plan.volume, Destination: '/state', RW: true }],
    State: { Running: false, Pid: 0, Restarting: false, Dead: false, OOMKilled: false, Status: 'created', ExitCode: 0 },
    NetworkSettings: { Networks: { [plan.network]: {} } },
  };
  return { model, raw, plan, row };
}

async function workspace(t) {
  const root = await mkdtemp(join(tmpdir(), 'identity-job-'));
  await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

function runner(value, calls, options = {}) {
  let created = false, stopped = false, removed = false;
  return (_binary, args, settings) => {
    calls.push({ args, settings });
    if (options.fail?.(args, calls.length)) return { status: 1, stdout: '', stderr: 'fixture-private-output' };
    let output = '';
    if (args[0] === 'image') output = image + '\n';
    else if (args[0] === 'volume') output = JSON.stringify([{ Name: value.plan.volume, Driver: 'local', Scope: 'local', Options: null,
      Labels: { 'com.docker.compose.project': value.plan.project, 'com.docker.compose.volume': value.plan.volumeKey } }]);
    else if (args[0] === 'inspect') output = JSON.stringify([{ ...value.row,
      State: stopped ? { ...value.row.State, Running: false, Pid: 0, Status: 'exited' } : value.row.State }]);
    else if (args[0] === 'stop') stopped = true;
    else if (args[0] === 'rm') removed = true;
    else if (args.includes('create')) created = true;
    else if (args.includes('ps')) output = created && !removed ? cid + '\n' : '';
    return { status: 0, stdout: output, stderr: '' };
  };
}

for (const mode of ['check', 'install']) test(`${mode} records the acknowledged container before passing any private input`, async t => {
  const root = await workspace(t), value = fixture(mode), calls = [];
  const result = await runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode, image, lockDirectory: root,
    run: runner(value, calls), attach: async (container, bytes) => {
      assert.equal(container, cid);
      const path = join(root, 'identity-job/receipt.json'), receipt = JSON.parse(await readFile(path, 'utf8'));
      assert.equal(receipt.cid, cid); assert.equal(receipt.phase, 'created'); assert.equal(receipt.image, image);
      assert.equal((await lstat(path)).mode & 0o777, 0o600);
      const material = JSON.parse(bytes); assert.equal(material.instance, value.plan.instance);
      assert.equal(new URL(material.source_url).hostname, 'database');
      assert.equal(new URL(material.target_url).hostname, 'identity-database');
      assert.ok(!JSON.stringify(receipt).includes(new URL(material.source_url).password));
      value.row.State.Status = 'exited'; return ready;
    } });
  assert.deepEqual(result, { completed: true });
  assert.deepEqual(await readdir(root), []);
  assert.ok(calls.some(call => call.args.includes('create')));
  assert.ok(!calls.some(call => call.args.includes('up') || call.args.includes('stop') || call.args.includes('rm')));
  assert.ok(!JSON.stringify(calls).includes('b'.repeat(64)));
});

test('a lost create acknowledgement retains the durable intent and blocks every retry', async t => {
  const root = await workspace(t), value = fixture(), calls = [];
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'check', image, lockDirectory: root,
    run: runner(value, calls, { fail: args => args.includes('create') }), attach: () => assert.fail('unacknowledged create started') }),
  error => error.retainStartupLock === true && !error.message.includes('fixture-private'));
  const before = await readFile(join(root, 'identity-job/receipt.json'));
  assert.equal(JSON.parse(before).phase, 'creating');
  assert.equal(JSON.parse(before).cid, null);
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'install', image, lockDirectory: root,
    run: () => assert.fail('pending intent reached Docker'), attach: () => assert.fail('pending intent started') }), error => error.retainStartupLock === true);
  assert.deepEqual(await readFile(join(root, 'identity-job/receipt.json')), before);
});

for (const failure of ['throw', 'wrong-output', 'running', 'failed-exit', 'cancel', 'cancel-ready']) test(`acknowledged ${failure} is contained before the lock may be released`, async t => {
  const root = await workspace(t), value = fixture(), calls = [], controller = new AbortController();
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'check', image, lockDirectory: root,
    signal: controller.signal, run: runner(value, calls), attach: async () => {
      if (failure === 'throw') throw new Error('fixture-private-output');
      if (failure === 'wrong-output') return Buffer.from('fixture-private-output');
      if (failure === 'cancel') { controller.abort(); throw new Error('cancelled'); }
      if (failure === 'cancel-ready') { controller.abort(); return ready; }
      if (failure === 'running') { value.row.State.Running = true; value.row.State.Pid = 123; }
      else { value.row.State.Status = 'exited'; value.row.State.ExitCode = 1; }
      return ready;
    } }), error => !error.retainStartupLock && !error.message.includes('fixture-private'));
  assert.ok(calls.some(call => call.args[0] === 'stop' && call.args.at(-1) === cid));
  assert.ok(calls.some(call => call.args[0] === 'rm' && call.args.at(-1) === cid));
  assert.deepEqual(await readdir(root), []);
});

test('failed containment retains the CID and the startup lock', async t => {
  const root = await workspace(t), value = fixture(), calls = [];
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'check', image, lockDirectory: root,
    run: runner(value, calls, { fail: args => args[0] === 'stop' }), attach: async () => { throw new Error('fixture'); } }), error => error.retainStartupLock === true);
  assert.equal(JSON.parse(await readFile(join(root, 'identity-job/receipt.json'))).cid, cid);
  assert.ok(!calls.some(call => call.args[0] === 'rm'));
});

test('untrusted image and linked receipt roots do not create jobs or release a prior receipt', async t => {
  const root = await workspace(t), value = fixture(), calls = [];
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'check', image, lockDirectory: root,
    run: () => ({ status: 0, stdout: 'sha256:' + 'a'.repeat(64), stderr: '' }), attach: () => assert.fail() }));
  assert.deepEqual(await readdir(root), []);
  const elsewhere = join(root, 'other'); await mkdir(elsewhere, { mode: 0o700 }); await writeFile(join(elsewhere, 'sentinel'), 'unchanged');
  await symlink(elsewhere, join(root, 'identity-job'));
  await assert.rejects(runIdentityStorageJob({ composeArgs: ['-f', 'fixture.yaml'], rawModel: value.raw, mode: 'check', image, lockDirectory: root,
    run: runner(value, calls), attach: () => assert.fail() }), error => error.retainStartupLock === true);
  assert.equal(calls.length, 0);
  assert.equal(await readFile(join(elsewhere, 'sentinel'), 'utf8'), 'unchanged');
});

const mutations = [
  row => { row.Config.Env.push('PGPASSWORD=fixture-private'); },
  row => { row.Config.User = '0'; }, row => { row.Config.Cmd = ['install']; },
  row => { row.Config.Entrypoint = ['/bin/sh']; }, row => { row.Config.OpenStdin = false; },
  row => { row.HostConfig.ReadonlyRootfs = false; }, row => { row.HostConfig.Privileged = true; },
  row => { row.HostConfig.LogConfig.Type = 'json-file'; }, row => { row.HostConfig.CapAdd = ['SYS_ADMIN']; },
  row => { row.HostConfig.NetworkMode = 'host'; }, row => { row.HostConfig.Memory = 0; },
  row => { row.Mounts[0].Name = 'foreign'; }, row => { row.Mounts.push({ Type: 'bind', Destination: '/host' }); },
  row => { row.HostConfig.ExtraHosts = ['database:198.51.100.1']; }, row => { row.State.Running = true; },
  row => { row.NetworkSettings.Networks.other = {}; }, row => { row.Config.Labels['com.docker.compose.service'] = 'foreign'; },
  row => { row.HostConfig.Binds = ['/host-private:/state:rw']; },
];
for (const [index, change] of mutations.entries()) test(`unsafe actual container ${index} is refused`, () => {
  const { row, plan } = fixture(); change(row);
  assert.throws(() => verifyIdentityJob(row, plan, cid), error => !error.message.includes('fixture-private'));
});

test('media, malformed image coordinates and cross-network destinations are refused before Docker', () => {
  assert.throws(() => identityJobPlan('image/png', 'check', image));
  assert.throws(() => identityJobPlan(fixture().raw, 'check', 'image:latest'));
  const { model } = fixture(); model.services['identity-database'].networks = { other: null };
  assert.throws(() => identityJobPlan(JSON.stringify(model), 'install', image));
});

test('Docker named-volume bindings are accepted but externally backed volumes are refused', () => {
  const { row, plan } = fixture(); row.HostConfig.Binds = [plan.volume + ':/state:rw'];
  assert.equal(verifyIdentityJob(row, plan, cid), true);
  const volume = { Name: plan.volume, Driver: 'local', Scope: 'local', Options: null,
    Labels: { 'com.docker.compose.project': plan.project, 'com.docker.compose.volume': plan.volumeKey } };
  assert.equal(verifyIdentityStateVolume(volume, plan), true);
  for (const change of [v => { v.Options = { type: 'none', device: '/private', o: 'bind' }; },
    v => { v.Driver = 'remote'; }, v => { v.Labels['com.docker.compose.project'] = 'foreign'; }]) {
    const altered = structuredClone(volume); change(altered);
    assert.throws(() => verifyIdentityStateVolume(altered, plan));
  }
});

test('a previous stopped failure may be replaced but never counts as successful completion', () => {
  const { row, plan } = fixture(); row.State.Status = 'exited'; row.State.ExitCode = 1;
  assert.equal(verifyIdentityJob(row, plan, cid, 'stopped'), true);
  assert.throws(() => verifyIdentityJob(row, plan, cid, 'completed'));
  row.State.Running = true; row.State.Pid = 123;
  assert.throws(() => verifyIdentityJob(row, plan, cid, 'stopped'));
});
