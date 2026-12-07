import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, link, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';
import { buildLocalPostgresSupportImage, prepareLocalPostgresNative, admitPostgresNativeDatabase } from './postgres-native-startup.mjs';

const image = 'sha256:' + 'e'.repeat(64), digest = 'a'.repeat(64), cid = 'f'.repeat(64);
const message = 'PostgreSQL native startup is unavailable; keep traffic closed.';
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'native-startup-')); await chmod(root, 0o700);
  const lock = join(root, 'startup.lock'); await mkdir(lock, { mode: 0o700 });
  t.after(() => rm(root, { recursive: true, force: true }));
  const model = independentIdentityModel();
  const support = { completed: true, bundleDigest: digest, volume: model.name + '_postgres_native_' + digest };
  const calls = [];
  const state = { failSQL: false, sqlOutput: 'milvago-native-support-ready\n', mutateModel: null, mutateContainer: null };
  const currentModel = args => {
    const value = structuredClone(model);
    const overlay = args.find(value => value.endsWith('.json'));
    if (overlay) {
      const extra = JSON.parse(readFileSync(overlay));
      Object.assign(value.volumes, extra.volumes); value.services.database.volumes.push(...extra.services.database.volumes);
    }
    state.mutateModel?.(value); return value;
  };
  const run = (_binary, args, options) => {
    calls.push({ args, options }); let stdout = '';
    if (args[0] === 'compose' && args.includes('config')) stdout = JSON.stringify(currentModel(args));
    else if (args[0] === 'compose' && args.includes('ps')) stdout = cid;
    else if (args[0] === 'image') stdout = image;
    else if (args[0] === 'inspect') {
      const row = { Id: cid, Image: image, Config: { Labels: { 'com.docker.compose.project': model.name, 'com.docker.compose.service': 'database' } },
        State: { Running: true, Pid: 123, Paused: false, Restarting: false },
        Mounts: [{ Type: 'volume', Driver: 'local', Name: support.volume, Destination: '/opt/milvago/postgres/extension', RW: false }] };
      state.mutateContainer?.(row); stdout = JSON.stringify([row]);
    }
    if (args.includes('postgres-native-admission')) stdout = state.sqlOutput;
    return { status: args.includes('postgres-native-admission') && state.failSQL ? 1 : 0, stdout, stderr: '' };
  };
  const options = { composeArgs: ['-f', 'fixture.yaml'], startupLock: lock, run,
    buildImage: value => { assert.equal(value.project, model.name); calls.push({ args: ['build-source'] }); return image; },
    prepareSupport: async value => {
      assert.equal(value.image, image); assert.equal(value.lockDirectory, lock);
      calls.push({ args: ['prepare-support'] }); return support;
    } };
  const admission = { database: 'milvago', migrationRole: 'milvago_migration', runtimeRole: 'milvago_runtime', projectorRole: 'milvago_projector' };
  return { root, lock, model, support, calls, state, run, options, admission };
}

test('local preparation builds explicitly, publishes only public coordinates and drains writers before PostgreSQL recreation', async t => {
  const value = await fixture(t), prepared = await prepareLocalPostgresNative(value.options);
  assert.equal(prepared.support, value.support); assert.equal(prepared.restartBackupScheduler, false);
  const path = prepared.composeArgs.at(-1), bytes = await readFile(path);
  assert.equal(JSON.parse(bytes).volumes['postgres-native-support'].name, value.support.volume);
  assert.ok(!bytes.includes(Buffer.from('POSTGRES_PASSWORD')) && !bytes.includes(Buffer.from('b'.repeat(64))));
  const stop = value.calls.find(call => call.args.includes('stop'));
  assert.ok(stop.args.includes('application') && stop.args.includes('identity'));
  assert.ok(!value.calls.some(call => call.args.includes('up')));
  const before = bytes;
  await prepareLocalPostgresNative(value.options); assert.deepEqual(await readFile(path), before);
  assert.deepEqual(await readdir(value.lock), []);
});

for (const size of [0, 1, 40, -1]) test(`an interrupted staging prefix of ${size} bytes resumes before Compose sees the final name`, async t => {
  const value = await fixture(t), first = await prepareLocalPostgresNative(value.options);
  const path = first.composeArgs.at(-1), bytes = await readFile(path), pending = path + '.pending';
  await rm(path); await writeFile(pending, size < 0 ? bytes : bytes.subarray(0, size), { mode: 0o600 });
  value.calls.length = 0;
  const resumed = await prepareLocalPostgresNative(value.options);
  assert.equal(resumed.composeArgs.at(-1), path); assert.deepEqual(await readFile(path), bytes);
  await assert.rejects(stat(pending), { code: 'ENOENT' });
  assert.equal((await stat(path)).nlink, 1); assert.ok(value.calls.some(call => call.args.includes('stop')));
});

test('a crash after atomic publication removes only its matching staging alias on retry', async t => {
  const value = await fixture(t), first = await prepareLocalPostgresNative(value.options);
  const path = first.composeArgs.at(-1), bytes = await readFile(path), pending = path + '.pending';
  await link(path, pending); assert.equal((await stat(path)).nlink, 2);
  await prepareLocalPostgresNative(value.options);
  assert.deepEqual(await readFile(path), bytes); assert.equal((await stat(path)).nlink, 1);
  await assert.rejects(stat(pending), { code: 'ENOENT' });
});

for (const kind of ['foreign-prefix', 'symlink', 'unrelated-alias', 'writable', 'oversized']) test(`untrusted ${kind} staging refuses without replacing the final overlay`, async t => {
  const value = await fixture(t), first = await prepareLocalPostgresNative(value.options);
  const path = first.composeArgs.at(-1), bytes = await readFile(path), pending = path + '.pending';
  if (kind === 'symlink') await symlink(path, pending);
  else if (kind === 'unrelated-alias') {
    await writeFile(join(value.root, 'unrelated'), bytes, { mode: 0o600 });
    await link(join(value.root, 'unrelated'), pending);
  } else await writeFile(pending, kind === 'foreign-prefix' ? 'image/png' : kind === 'oversized' ? Buffer.alloc(4097) : bytes,
    { mode: kind === 'writable' ? 0o666 : 0o600 });
  if (kind === 'writable') await chmod(pending, 0o666);
  value.calls.length = 0;
  await assert.rejects(prepareLocalPostgresNative(value.options), { message });
  assert.deepEqual(await readFile(path), bytes); assert.ok(!value.calls.some(call => call.args.includes('stop')));
});

test('the local build accepts an immutable ID only after the explicit selected-source build succeeds', () => {
  const calls = [];
  const result = buildLocalPostgresSupportImage({ project: 'fixture', run: (binary, args) => {
    assert.equal(binary, 'docker'); calls.push(args); return { status: 0, stdout: image + '\n', stderr: '' };
  } });
  assert.equal(result, image); assert.equal(calls[0][0], 'build'); assert.equal(calls[1][0], 'image');
  assert.ok(calls[0].includes('--file') && calls[0].includes('fixture-backup:local'));
  assert.throws(() => buildLocalPostgresSupportImage({ project: 'fixture', run: () => ({ status: 1 }) }), { message });
  assert.throws(() => buildLocalPostgresSupportImage({ project: 'image/png', run: () => assert.fail() }), { message });
});

for (const kind of ['foreign-bytes', 'symlink', 'writable']) test(`an existing ${kind} overlay is preserved and refuses startup`, async t => {
  const value = await fixture(t), path = join(value.root, 'compose.postgres-native-' + digest + '.json');
  if (kind === 'symlink') {
    await writeFile(join(value.root, 'sentinel'), 'unchanged'); await symlink(join(value.root, 'sentinel'), path);
  } else if (kind === 'foreign-bytes') await writeFile(path, 'image/png', { mode: 0o600 });
  else {
    await prepareLocalPostgresNative(value.options); await chmod(path, 0o666); value.calls.length = 0;
  }
  const before = await readFile(path);
  await assert.rejects(prepareLocalPostgresNative(value.options), { message });
  assert.deepEqual(await readFile(path), before); assert.ok(!value.calls.some(call => call.args.includes('stop')));
});

test('an unresolved native job propagates the startup lock retention requirement', async t => {
  const value = await fixture(t);
  await assert.rejects(prepareLocalPostgresNative({ ...value.options, prepareSupport: () => {
    const error = new Error('private fixture'); error.retainStartupLock = true; throw error;
  } }), error => error.message === message && error.retainStartupLock === true);
});

test('administrator admission uses the actual read-only mount and passes no credential in arguments or public files', async t => {
  const value = await fixture(t), prepared = await prepareLocalPostgresNative(value.options);
  const result = await admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run });
  assert.deepEqual(result, { admitted: true });
  const call = value.calls.find(call => call.args.includes('postgres-native-admission'));
  assert.equal(call.options.stdio[0], 'pipe');
  assert.ok(call.options.input.includes(Buffer.from('native PostgreSQL migration role is incompatible')));
  assert.ok(call.args.includes('milvago_migration') && call.args.some(arg => arg.includes('PGPASSWORD="$POSTGRES_PASSWORD"')));
  assert.ok(!JSON.stringify(value.calls).includes('b'.repeat(64)));
  assert.ok(!value.calls.some(call => call.args.includes('up')));
});

for (const [index, change] of [
  row => { row.Image = 'sha256:' + 'a'.repeat(64); }, row => { row.Config.Labels['com.docker.compose.project'] = 'foreign'; },
  row => { row.Mounts[0].RW = true; }, row => { row.Mounts[0].Name = 'foreign'; },
  row => { row.Mounts.push({ Type: 'bind', Destination: '/opt/milvago', RW: true }); },
  row => { row.Mounts.push({ Type: 'bind', Destination: '/opt/milvago/postgres/extension/milvago_lockcheck.so', RW: false }); },
  row => { row.Mounts.push({ ...row.Mounts[0], Destination: '/writable-module', RW: true }); },
  row => { row.State.Paused = true; }, row => { row.State.Pid = 0; },
].entries()) test(`unadmitted actual database container ${index} receives no administrator SQL`, async t => {
  const value = await fixture(t), prepared = await prepareLocalPostgresNative(value.options);
  value.state.mutateContainer = change;
  await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run }), { message });
  assert.ok(!value.calls.some(call => call.args.includes('postgres-native-admission')));
});

test('model shadow mounts and malformed role coordinates refuse before administrator execution', async t => {
  const value = await fixture(t), prepared = await prepareLocalPostgresNative(value.options);
  for (const invalid of ['image/png', 'x'.repeat(64), 'runtime;DROP TABLE anything', {}, null]) {
    await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, runtimeRole: invalid, run: value.run }), { message });
  }
  value.state.mutateModel = model => model.services.database.volumes.push({ type: 'bind', source: '/private', target: '/opt/milvago/postgres' });
  await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run }), { message });
  assert.ok(!value.calls.some(call => call.args.includes('postgres-native-admission')));
});

test('a failed SQL admission never resumes the backup scheduler', async t => {
  const value = await fixture(t); value.model.services['backup-scheduler'] = {};
  const prepared = await prepareLocalPostgresNative(value.options);
  assert.equal(prepared.restartBackupScheduler, true); value.state.failSQL = true;
  await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run }), { message });
  assert.ok(!value.calls.some(call => call.args.includes('up')));
  value.state.failSQL = false;
  await admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run });
  const sqlIndex = value.calls.findLastIndex(call => call.args.includes('postgres-native-admission'));
  const upIndex = value.calls.findLastIndex(call => call.args.includes('up'));
  assert.ok(upIndex > sqlIndex && value.calls[upIndex].args.includes('backup-scheduler'));
});

test('a zero exit without the final SQL acknowledgement cannot advertise admission or resume backups', async t => {
  const value = await fixture(t); value.model.services['backup-scheduler'] = {};
  const prepared = await prepareLocalPostgresNative(value.options);
  for (const output of ['', 'image/png', 'milvago-native-support-ready\r\n']) {
    value.state.sqlOutput = output;
    await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run }), { message });
  }
  assert.ok(!value.calls.some(call => call.args.includes('up')));
});

test('no application or second database mount can make the native volume writable through an alias', async t => {
  const value = await fixture(t), prepared = await prepareLocalPostgresNative(value.options);
  for (const service of ['application', 'database']) {
    value.state.mutateModel = model => {
      model.volumes['native-alias'] = { external: true, name: value.support.volume };
      model.services[service].volumes ??= [];
      model.services[service].volumes.push({ type: 'volume', source: 'native-alias', target: '/writable-module', read_only: false });
    };
    await assert.rejects(admitPostgresNativeDatabase({ ...prepared, ...value.admission, run: value.run }), { message });
  }
  assert.ok(!value.calls.some(call => call.args.includes('postgres-native-admission')));
});
