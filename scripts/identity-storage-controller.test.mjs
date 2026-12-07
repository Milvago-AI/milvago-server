import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { PassThrough } from 'node:stream';
import { parseIdentityInstallRequest, readIdentityRequest, runIdentityStorageController } from './identity-storage-controller.mjs';

const value = { version: 1, instance: 'a'.repeat(64), source_url: 'postgres://admin:source@source/postgres?sslmode=disable',
  target_url: 'postgres://admin:target@target/milvago_identity?sslmode=disable' };
const bytes = () => Buffer.from(JSON.stringify(value) + '\n');
const ready = Buffer.from('{"identity_storage":"ready"}\n');
async function folder(t) {
  const path = await mkdtemp(join(tmpdir(), 'identity-controller-'));
  t.after(() => rm(path, { recursive: true, force: true })); return path;
}

test('private installation input rejects duplicates, extra material and ambiguous framing', () => {
  assert.deepEqual(parseIdentityInstallRequest(bytes()), value);
  for (const input of [Buffer.from('null'), Buffer.from('image/png'), Buffer.from(' '.repeat(16385)),
    Buffer.from(bytes().toString().replace('"version":1', '"version":1,"version":1')),
    Buffer.from(JSON.stringify({ ...value, password: 'extra' }) + '\n'), Buffer.concat([bytes(), bytes()]),
    Buffer.from(JSON.stringify({ ...value, instance: '0'.repeat(64) }) + '\n'),
    Buffer.from(JSON.stringify({ ...value, source_url: ['image/png'] }) + '\n')]) {
    assert.throws(() => parseIdentityInstallRequest(input), /keep traffic closed/);
  }
});

test('install sends only expected fields to helpers and persists no credentials', async t => {
  const directory = await folder(t); const calls = []; let bound = false;
  const invoke = async (operation, input) => {
    calls.push(operation); const request = JSON.parse(input);
    assert.equal(request.source_url, value.source_url); assert.equal(request.target_url, value.target_url);
    if (operation === 'observe') {
      assert.deepEqual(Object.keys(request), ['version', 'source_url', 'target_url']);
      return Buffer.from(JSON.stringify({ version: 1, source_system_id: '11', target_system_id: '22', target_database_oid: 42,
        target_state: bound ? 'bound' : 'empty' }) + '\n');
    }
    assert.deepEqual(Object.keys(request), ['version', 'instance', 'source_system_id', 'target_system_id', 'target_database_oid', 'source_url', 'target_url']);
    bound = true; return ready;
  };
  assert.deepEqual(await runIdentityStorageController({ mode: 'install', input: bytes(), directory, invoke }), ready);
  assert.deepEqual(calls, ['observe', 'prepare', 'check']);
  const state = await readFile(join(directory, 'identity-storage/state.json'), 'utf8');
  assert(!state.includes('postgres://') && !state.includes('source_url') && !state.includes('password'));
  await runIdentityStorageController({ mode: 'check', input: bytes(), directory, invoke });
  assert.deepEqual(calls, ['observe', 'prepare', 'check', 'observe', 'check']);
});

test('ordinary startup with no state never invokes the privileged helper', async t => {
  const directory = await folder(t); let called = false;
  await assert.rejects(runIdentityStorageController({ mode: 'check', input: bytes(), directory,
    invoke: async () => { called = true; return ready; } }), /keep traffic closed/);
  assert.equal(called, false);
});

test('helper failures never disclose their private diagnostics', async t => {
  const directory = await folder(t);
  await assert.rejects(runIdentityStorageController({ mode: 'install', input: bytes(), directory,
    invoke: async () => { throw Error(value.source_url); } }), error => error.message === 'Identity installation did not complete; keep traffic closed.');
});

test('a canonical newline completes the private request while Compose keeps stdin open', { timeout: 1000 }, async t => {
  const stream = new PassThrough(); t.after(() => stream.destroy());
  const result = readIdentityRequest(stream);
  stream.write(bytes());
  assert.deepEqual(await result, bytes());
  assert.equal(stream.writableEnded, false);
  assert.equal(stream.destroyed, true);
  assert.equal(stream.readableFlowing, false);
});

test('fragmented input is assembled once without waiting for channel closure', { timeout: 1000 }, async t => {
  const stream = new PassThrough(); t.after(() => stream.destroy());
  const result = readIdentityRequest(stream), expected = bytes();
  for (let index = 0; index < expected.length; index += 7) stream.write(expected.subarray(index, index + 7));
  assert.deepEqual(await result, expected);
});

test('invalid, oversized or multiple frames in one delivery are rejected before processing', async () => {
  for (const input of [Buffer.from([255, 10]), Buffer.from('image/png\n'), Buffer.alloc(16385, 97),
    Buffer.concat([bytes(), bytes()]), Buffer.from(JSON.stringify({ ...value, extra: true }) + '\n')]) {
    const stream = new PassThrough();
    const result = readIdentityRequest(stream); stream.write(input);
    await assert.rejects(result, /keep traffic closed/); stream.destroy();
  }
});

test('EOF before the canonical terminator and cancellation reject the request', async () => {
  const stream = new PassThrough(), result = readIdentityRequest(stream);
  stream.end(bytes().subarray(0, -1)); await assert.rejects(result, /keep traffic closed/);
  const second = new PassThrough(), controller = new AbortController();
  const cancelled = readIdentityRequest(second, controller.signal);
  second.write(bytes().subarray(0, 8)); controller.abort();
  await assert.rejects(cancelled, /keep traffic closed/); second.destroy();
});
