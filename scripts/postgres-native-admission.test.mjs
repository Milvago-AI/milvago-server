import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validatePostgresNativeInstallation as validate } from './postgres-native-admission.mjs';
import { postgresNativeFixture } from './postgres-native-test-fixtures.mjs';

const message = 'PostgreSQL native installation admission failed; keep traffic closed.';
const encode = value => Buffer.from(JSON.stringify(value));
function fixture(operation = 'install-postgres-support') {
  const { plan, row, volume } = postgresNativeFixture(operation);
  row.Name = '/mvb-' + plan.nonce; row.Config.Labels['ai.milvago.install.owner'] = plan.nonce;
  return { expected: { project: plan.project, image: plan.image, nonce: plan.nonce, operation,
    bundleDigest: plan.volume ? plan.bundleDigest : undefined, cid: row.Id },
    packet: { containers: [row], volumes: plan.volume ? [volume] : [] } };
}
function database() {
  const { expected } = fixture();
  expected.databaseImage = 'sha256:' + '7'.repeat(64); expected.cid = 'c'.repeat(64);
  const volume = expected.project + '_postgres_native_' + expected.bundleDigest;
  const model = { name: expected.project, services: { database: {
    image: 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b',
    environment: { POSTGRES_PASSWORD: 'fixture-secret-that-must-not-be-printed' },
    volumes: [{ type: 'volume', source: 'postgres-native-support', target: '/opt/milvago/postgres/extension',
      read_only: true, volume: { nocopy: true } }] } },
    volumes: { 'postgres-native-support': { external: true, name: volume } } };
  const row = { Id: expected.cid, Image: expected.databaseImage,
    Config: { Labels: { 'com.docker.compose.project': expected.project, 'com.docker.compose.service': 'database' } },
    State: { Running: true, Pid: 123, Paused: false, Restarting: false },
    Mounts: [{ Type: 'volume', Driver: 'local', Name: volume, Destination: '/opt/milvago/postgres/extension', RW: false }] };
  return { expected, packet: { model, containers: [row] } };
}

for (const operation of ['postgres-support-digest', 'install-postgres-support', 'check-postgres-support']) {
  test(`public ${operation} requires the worker name, owner, immutable image and exact sandbox`, () => {
    const { expected, packet } = fixture(operation);
    assert.equal(validate('created', encode(packet), expected), 'MILVAGO-POSTGRES-NATIVE/1 created\n');
    packet.containers[0].State.Status = 'exited';
    assert.equal(validate('completed', encode(packet), expected), 'MILVAGO-POSTGRES-NATIVE/1 completed\n');
  });
}
for (const [index, mutate] of [
  value => { value.packet.containers[0].Name = '/foreign'; },
  value => { value.packet.containers[0].Config.Labels['ai.milvago.install.owner'] = 'a'.repeat(64); },
  value => { value.expected.cid = 'a'.repeat(64); }, value => { value.expected.image = 'sha256:' + 'a'.repeat(64); },
  value => { value.expected.nonce = '0'.repeat(64); }, value => { value.packet.containers.push(value.packet.containers[0]); },
  value => { value.packet.volumes[0].Options = { type: 'none', device: '/private', o: 'bind' }; },
  value => { value.packet.private = 'must-not-be-printed'; },
].entries()) test(`public job mismatch ${index} is refused`, () => {
  const value = fixture(); mutate(value); assert.throws(() => validate('created', encode(value.packet), value.expected), { message });
});

test('the public overlay contains only the expected versioned volume and a readonly nocopy mount', () => {
  const { expected } = fixture(), result = JSON.parse(validate('overlay', Buffer.alloc(0), expected));
  assert.deepEqual(Object.keys(result.services), ['database']); assert.deepEqual(Object.keys(result.services.database), ['volumes']);
  assert.equal(result.volumes['postgres-native-support'].name, expected.project + '_postgres_native_' + expected.bundleDigest);
  assert.equal(result.services.database.volumes[0].read_only, true);
  assert.throws(() => validate('overlay', Buffer.from('image/png'), expected), { message });
});

test('an installation owner must match the native worker and persistent volume', () => {
  const value = fixture(), owner = '1'.repeat(32);
  value.expected.installationId = owner;
  assert.throws(() => validate('created', encode(value.packet), value.expected), { message });
  value.packet.containers[0].Config.Labels['ai.milvago.installation.id'] = owner;
  value.packet.volumes[0].Labels['ai.milvago.installation.id'] = owner;
  assert.equal(validate('created', encode(value.packet), value.expected), 'MILVAGO-POSTGRES-NATIVE/1 created\n');
  value.packet.volumes[0].Labels['ai.milvago.installation.id'] = '2'.repeat(32);
  assert.throws(() => validate('created', encode(value.packet), value.expected), { message });
});

test('database admission checks both the effective model and actual container without returning private configuration', () => {
  const { packet, expected } = database();
  const result = validate('database', encode(packet), expected);
  assert.equal(result, 'MILVAGO-POSTGRES-NATIVE/1 database\n'); assert.ok(!result.includes('fixture-secret'));
  assert.equal(validate('model', encode({ model: packet.model }), expected), 'MILVAGO-POSTGRES-NATIVE/1 model\n');
});

test('project discovery returns only its bounded name from the effective official database model', () => {
  const { packet, expected } = database();
  assert.equal(validate('project', encode({ model: packet.model }), { image: expected.image }),
    'MILVAGO-POSTGRES-NATIVE/1 project\nfixture\n');
  packet.model.name = 'foreign\nfield';
  assert.throws(() => validate('project', encode({ model: packet.model }), expected), { message });
});

test('an installation owner must match both the database model and actual container', () => {
  const { packet, expected } = database(), owner = '1'.repeat(32); expected.installationId = owner;
  assert.throws(() => validate('database', encode(packet), expected), { message });
  packet.model.services.database.labels = { 'ai.milvago.installation.id': owner };
  assert.throws(() => validate('database', encode(packet), expected), { message });
  packet.containers[0].Config.Labels['ai.milvago.installation.id'] = owner;
  assert.equal(validate('database', encode(packet), expected), 'MILVAGO-POSTGRES-NATIVE/1 database\n');
});
for (const [index, mutate] of [
  value => { value.expected.project = 'foreign'; }, value => { value.expected.databaseImage = 'sha256:' + 'a'.repeat(64); },
  value => { value.packet.containers[0].State.Running = false; },
  value => { value.packet.containers[0].Mounts[0].RW = true; },
  value => { value.packet.containers[0].Mounts.push({ ...value.packet.containers[0].Mounts[0], Destination: '/alias', RW: true }); },
  value => { value.packet.model.services.application = { volumes: [{ type: 'volume', source: 'postgres-native-support', target: '/module' }] }; },
  value => { value.packet.model.services.database.volumes[0].read_only = false; },
  value => { value.packet.model.services.database.image = 'postgres:latest'; },
].entries()) test(`public database mismatch ${index} cannot pass admission`, () => {
  const value = database(); mutate(value); assert.throws(() => validate('database', encode(value.packet), value.expected), { message });
});

test('media, non-UTF8, oversize, unknown commands and non-buffer inputs receive only the fixed error', () => {
  const { expected } = fixture();
  for (const bytes of [Buffer.from('image/png'), Buffer.from([0xff]), Buffer.alloc(524289), [], null]) {
    assert.throws(() => validate('created', bytes, expected), { message });
  }
  assert.throws(() => validate('image/png', Buffer.alloc(0), expected), { message });
});

test('the actual command emits a fixed acknowledgement and masks malformed private input', () => {
  const { expected, packet } = database();
  const env = { PATH: '/unavailable', HOME: '/scratch', TMPDIR: '/scratch', MILVAGO_NATIVE_PROJECT: expected.project,
    MILVAGO_NATIVE_IMAGE: expected.image, MILVAGO_NATIVE_DIGEST: expected.bundleDigest,
    MILVAGO_NATIVE_DATABASE_IMAGE: expected.databaseImage, MILVAGO_NATIVE_CID: expected.cid };
  const execute = input => spawnSync(process.execPath, [fileURLToPath(new URL('./postgres-native-admission.mjs', import.meta.url)), 'database'],
    { input, env, encoding: 'utf8', timeout: 5000, maxBuffer: 4096 });
  const success = execute(encode(packet)); assert.equal(success.status, 0); assert.equal(success.stdout, 'MILVAGO-POSTGRES-NATIVE/1 database\n');
  const failure = execute(Buffer.from('image/png fixture-secret-that-must-not-be-printed'));
  assert.equal(failure.status, 1); assert.equal(failure.stdout, ''); assert.equal(failure.stderr, message + '\n');
});
