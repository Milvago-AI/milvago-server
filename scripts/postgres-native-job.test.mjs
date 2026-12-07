import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { postgresNativeJobPlan, verifyPostgresNativeJob, verifyPostgresNativeVolume,
  runPostgresNativeJob, preparePostgresNativeSupport, postgresNativeComposeOverlay } from './postgres-native-job.mjs';

import { postgresNativeFixture as fixture } from './postgres-native-test-fixtures.mjs';

const image = 'sha256:' + 'e'.repeat(64), cid = 'f'.repeat(64), nonce = 'b'.repeat(64), bundleDigest = 'a'.repeat(64);
const message = 'PostgreSQL native support did not complete; keep traffic closed.';
async function workspace(t) {
  const root = await mkdtemp(join(tmpdir(), 'native-job-')); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true })); return root;
}
function execution(root, value, calls, { existing = false, failCreate = false } = {}) {
  let removed = false, available = existing;
  const receipt = join(root, 'postgres-native-job/receipt.json');
  return { run: (_binary, args) => {
    calls.push(args); let stdout = '';
    if (args[0] === 'image') stdout = image;
    else if (args[0] === 'volume') {
      if (args[1] === 'ls') stdout = available ? value.plan.volume : '';
      if (args[1] === 'create') {
        assert.equal(JSON.parse(readFileSync(receipt)).phase, 'creating');
        available = true; stdout = value.plan.volume;
      }
      if (args[1] === 'inspect') {
        if (!available) return { status: 1, stdout: '', stderr: 'private fixture' };
        stdout = JSON.stringify([value.volume]);
      }
    } else if (args[0] === 'create') {
      const record = JSON.parse(readFileSync(receipt)); assert.equal(record.phase, 'creating'); assert.equal(record.cid, null);
      if (failCreate) return { status: 1, stdout: '', stderr: 'private fixture' };
      stdout = cid;
    } else if (args[0] === 'inspect') stdout = JSON.stringify([value.row]);
    else if (args[0] === 'stop') { value.row.State.Running = false; value.row.State.Pid = 0; value.row.State.Status = 'exited'; }
    else if (args[0] === 'rm') removed = true;
    else if (args[0] === 'ps') stdout = removed ? '' : cid;
    return { status: 0, stdout, stderr: '' };
  }, attach: async (container, input) => {
    assert.equal(container, cid);
    assert.equal(input.toString(), 'MILVAGO-INSTALL-ACK/1 ' + nonce + ' ' + value.plan.operation + '\n');
    const record = JSON.parse(await readFile(receipt)); assert.equal(record.cid, cid); assert.equal(record.phase, 'created');
    value.row.State.Status = 'exited';
    return value.plan.operation === 'postgres-support-digest' ? Buffer.from(bundleDigest + '\n') : Buffer.alloc(0);
  } };
}

for (const operation of ['postgres-support-digest', 'install-postgres-support', 'check-postgres-support']) {
  test(`${operation} validates the actual contract and acknowledges only a recorded container`, async t => {
    const root = await workspace(t), value = fixture(operation), calls = [];
    const result = await runPostgresNativeJob({ ...value.plan, bundleDigest: value.plan.volume ? bundleDigest : undefined,
      lockDirectory: root, ...execution(root, value, calls, { existing: operation === 'check-postgres-support' }) });
    assert.equal(result.completed, true); assert.equal(result.bundleDigest, bundleDigest); assert.equal(result.volume, value.plan.volume);
    assert.equal(verifyPostgresNativeJob({ ...value.row, State: { ...value.row.State, Status: 'created' } }, value.plan, cid), true);
    assert.deepEqual(await readdir(root), []);
    const create = calls.find(args => args[0] === 'create');
    assert.ok(create.includes('--network=none') && create.includes('--read-only'));
    assert.ok(calls.some(args => args[0] === 'rm') && calls.at(-1).includes('id=' + cid));
    assert.equal(calls.some(args => args[0] === 'volume' && args[1] === 'create'), operation === 'install-postgres-support');
  });
}

test('a lost native create acknowledgement retains intent and never starts the job', async t => {
  const root = await workspace(t), value = fixture(), calls = [];
  await assert.rejects(runPostgresNativeJob({ ...value.plan, lockDirectory: root, ...execution(root, value, calls, { failCreate: true }),
    attach: () => assert.fail('unacknowledged job started') }), error => error.message === message && error.retainStartupLock === true);
  const receipt = JSON.parse(await readFile(join(root, 'postgres-native-job/receipt.json')));
  assert.equal(receipt.phase, 'creating'); assert.equal(receipt.cid, null);
});

test('a check never creates a missing volume', async t => {
  const root = await workspace(t), value = fixture('check-postgres-support'), calls = [];
  await assert.rejects(runPostgresNativeJob({ ...value.plan, lockDirectory: root, ...execution(root, value, calls),
    attach: () => assert.fail() }), error => error.message === message && !error.retainStartupLock);
  assert.ok(!calls.some(args => args[0] === 'create' || args[1] === 'create'));
  assert.deepEqual(await readdir(root), []);
});

for (const output of [Buffer.from('image/png'), Buffer.from('A'.repeat(64) + '\n'), Buffer.from('0'.repeat(64) + '\n'),
  Buffer.from(bundleDigest + '\r\n'), Buffer.concat([Buffer.alloc(64, 0xe1), Buffer.from('\n')])]) {
  test(`noncanonical digest output ${output.toString('hex').slice(0, 12)} is refused and contained`, async t => {
    const root = await workspace(t), value = fixture('postgres-support-digest'), calls = [];
    await assert.rejects(runPostgresNativeJob({ ...value.plan, bundleDigest: undefined, lockDirectory: root,
      ...execution(root, value, calls), attach: () => output }), { message });
    assert.ok(calls.some(args => args[0] === 'stop') && calls.some(args => args[0] === 'rm'));
    assert.deepEqual(await readdir(root), []);
  });
}

const mutations = [
  row => { row.Image = 'sha256:' + 'a'.repeat(64); }, row => { row.Config.User = '0'; },
  row => { row.Config.Labels['ai.milvago.job.nonce'] = 'c'.repeat(64); }, row => { row.Config.Cmd[2] = 'binary-digest'; },
  row => { row.Config.Env.push('PGPASSWORD=private fixture'); }, row => { row.Config.Entrypoint = ['/bin/sh']; },
  row => { row.HostConfig.ReadonlyRootfs = false; }, row => { row.HostConfig.NetworkMode = 'host'; },
  row => { row.HostConfig.MemorySwap = -1; }, row => { row.HostConfig.CapAdd = ['SYS_ADMIN']; },
  row => { row.HostConfig.LogConfig.Type = 'json-file'; }, row => { row.HostConfig.AutoRemove = true; },
  row => { row.HostConfig.Binds = ['/private:/host:ro']; }, row => { row.HostConfig.IpcMode = 'host'; },
  row => { row.HostConfig.Ulimits[1].Hard = -1; }, row => { row.Config.OpenStdin = false; },
  row => { row.Mounts[0].Name = 'foreign'; }, row => { row.Mounts[0].Type = 'bind'; },
  row => { row.HostConfig.Mounts[0].VolumeOptions = { DriverConfig: { Name: 'remote' } }; },
  row => { row.Mounts.push({ Type: 'bind', Destination: '/socket' }); },
  row => { row.State.Running = true; row.State.Pid = 123; }, row => { row.State.OOMKilled = true; },
  row => { row.NetworkSettings.Networks.other = {}; }, row => { row.HostConfig.CgroupnsMode = 'host'; },
  row => { row.Config.StdinOnce = false; }, row => { row.Config.WorkingDir = '/home/foreign'; },
];
for (const [index, mutate] of mutations.entries()) test(`unsafe native container ${index} is refused before ACK`, () => {
  const { plan, row } = fixture(); mutate(row); assert.throws(() => verifyPostgresNativeJob(row, plan, cid), { message });
});

test('check requires a read-only nocopy mount and local volume without a driver override', () => {
  const { plan, row, volume } = fixture('check-postgres-support');
  assert.equal(verifyPostgresNativeJob(row, plan, cid), true); assert.equal(verifyPostgresNativeVolume(volume, plan), true);
  for (const change of [v => { v.Options = { type: 'none', device: '/private', o: 'bind' }; },
    v => { v.Driver = 'remote'; }, v => { v.Labels['ai.milvago.postgres-support'] = 'c'.repeat(64); }]) {
    const copy = structuredClone(volume); change(copy); assert.throws(() => verifyPostgresNativeVolume(copy, plan), { message });
  }
  row.HostConfig.Mounts[0].VolumeOptions.NoCopy = false;
  assert.throws(() => verifyPostgresNativeJob(row, plan, cid), { message });
});

test('public overlay adds only the versioned external volume and read-only database mount', () => {
  const value = JSON.parse(postgresNativeComposeOverlay({ project: 'fixture', bundleDigest }));
  assert.deepEqual(Object.keys(value.services), ['database']); assert.deepEqual(Object.keys(value.services.database), ['volumes']);
  assert.equal(value.services.database.volumes[0].read_only, true); assert.equal(value.services.database.volumes[0].volume.nocopy, true);
  assert.deepEqual(value.volumes['postgres-native-support'], { external: true, name: fixture().plan.volume });
  for (const invalid of ['image/png', '../../outside', null, {}, 'A'.repeat(64)]) {
    assert.throws(() => postgresNativeComposeOverlay({ project: 'fixture', bundleDigest: invalid }));
    assert.throws(() => postgresNativeComposeOverlay({ project: invalid, bundleDigest }));
  }
});

test('the preparation coordinator binds install and read-only check to the digest read from the same image', async t => {
  const root = await workspace(t), operations = [], calls = [];
  let active, bridge;
  const result = await preparePostgresNativeSupport({ project: 'fixture', image, nonce, lockDirectory: root,
    run: (binary, args, settings) => {
      if (args[0] === 'image') {
        // A new helper is selected before each job; the public receipt is not
        // needed to infer an operation or to construct its expected contract.
        const operation = ['postgres-support-digest', 'install-postgres-support', 'check-postgres-support'][operations.length];
        active = fixture(operation); bridge = execution(root, active, calls, { existing: operations.length === 2 });
      }
      return bridge.run(binary, args, settings);
    }, attach: async (container, input) => {
      operations.push(active.plan.operation); return bridge.attach(container, input);
    } });
  assert.deepEqual(operations, ['postgres-support-digest', 'install-postgres-support', 'check-postgres-support']);
  assert.equal(result.bundleDigest, bundleDigest); assert.equal(result.volume, fixture().plan.volume);
  assert.deepEqual(await readdir(root), []);
});
