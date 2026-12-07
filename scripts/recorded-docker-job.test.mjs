import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, lstat, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { runRecordedDockerJob } from './recorded-docker-job.mjs';

const image = 'sha256:' + 'e'.repeat(64), cid = 'f'.repeat(64);
const message = 'Fixture job failed; keep traffic closed.';
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'recorded-job-'));
  await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  const receipt = join(root, 'postgres-native-job/receipt.json'), events = [];
  const state = { removed: false, foreign: false, removalAcknowledged: true, refuseStop: false };
  const row = () => ({ Id: cid, Image: state.foreign ? 'sha256:' + 'a'.repeat(64) : image,
    State: { Running: false, Pid: 0, Restarting: false } });
  const owns = value => value.Id === cid && value.Image === image;
  const options = {
    receiptName: 'postgres-native-job', identity: { project: 'fixture', service: 'postgres-native-support', nonce: 'a'.repeat(64) },
    image, reference: image, input: Buffer.from('public-ack\n'), lockDirectory: root,
    removeCompleted: true, errorMessage: message,
    run: (_binary, args) => {
      events.push(args);
      let stdout = '';
      if (args[0] === 'image') stdout = image;
      if (args[0] === 'inspect') stdout = JSON.stringify([row()]);
      if (args[0] === 'rm') state.removed = true;
      if (args[0] === 'ps') stdout = state.removed && state.removalAcknowledged ? '' : cid;
      return { status: args[0] === 'stop' && state.refuseStop ? 1 : 0, stdout, stderr: '' };
    },
    beforeCreate: () => {},
    create: async () => {
      const value = JSON.parse(await readFile(receipt, 'utf8'));
      assert.equal(value.phase, 'creating'); assert.equal(value.cid, null);
      assert.equal((await lstat(receipt)).mode & 0o777, 0o600);
      events.push(['create']); return cid;
    },
    afterCreate: () => {},
    owns,
    verify: (value, container) => { assert.equal(container, cid); assert.ok(owns(value)); },
    acceptOutput: bytes => bytes.length === 0,
    attach: async (container, bytes) => {
      assert.equal(container, cid); assert.equal(bytes.toString(), 'public-ack\n');
      const value = JSON.parse(await readFile(receipt, 'utf8'));
      assert.equal(value.phase, 'created'); assert.equal(value.cid, cid);
      events.push(['attach']); return Buffer.alloc(0);
    },
  };
  return { root, receipt, events, state, options };
}

test('a public one-shot job records intent and CID, then proves removal before clearing its receipt', async t => {
  const { root, events, options } = await fixture(t);
  const result = await runRecordedDockerJob(options);
  assert.equal(result.completed, true); assert.equal(result.output.length, 0);
  assert.deepEqual(events.map(x => x[0]), ['image', 'create', 'inspect', 'attach', 'inspect', 'rm', 'ps']);
  assert.deepEqual(events.at(-1), ['ps', '--all', '--quiet', '--no-trunc', '--filter', 'id=' + cid]);
  assert.deepEqual(await readdir(root), []);
});

for (const invalid of ['../../outside', '/tmp/outside', 'image/png']) test(`invalid receipt coordinate ${invalid} cannot reach Docker`, async t => {
  const { root, events, options } = await fixture(t);
  await assert.rejects(runRecordedDockerJob({ ...options, receiptName: invalid }), { message });
  assert.deepEqual(events, []); assert.deepEqual(await readdir(root), []);
});

test('adapter fields cannot replace receipt authority, phase or CID', async t => {
  const { root, events, options } = await fixture(t);
  for (const key of ['version', 'image', 'phase', 'cid']) {
    await assert.rejects(runRecordedDockerJob({ ...options, identity: { ...options.identity, [key]: 'foreign' } }), { message });
  }
  assert.deepEqual(events, []); assert.deepEqual(await readdir(root), []);
});

test('unknown creation outcome preserves intent and blocks a retry without contacting Docker', async t => {
  const { receipt, events, options } = await fixture(t);
  await assert.rejects(runRecordedDockerJob({ ...options, create: () => { throw new Error('private fixture'); } }),
    error => error.message === message && error.retainStartupLock === true);
  const before = await readFile(receipt);
  assert.equal(JSON.parse(before).phase, 'creating'); assert.equal(JSON.parse(before).cid, null);
  events.length = 0;
  await assert.rejects(runRecordedDockerJob(options), error => error.retainStartupLock === true);
  assert.deepEqual(events, []); assert.deepEqual(await readFile(receipt), before);
});

test('an unacknowledged removal retains the recorded CID and startup lock', async t => {
  const { receipt, state, options } = await fixture(t);
  state.removalAcknowledged = false;
  await assert.rejects(runRecordedDockerJob(options), error => error.message === message && error.retainStartupLock === true);
  assert.equal(JSON.parse(await readFile(receipt)).cid, cid);
});

test('containment never stops a container whose admitted ownership has changed', async t => {
  const { receipt, state, events, options } = await fixture(t);
  await assert.rejects(runRecordedDockerJob({ ...options, attach: () => { state.foreign = true; throw new Error('private fixture'); } }),
    error => error.message === message && error.retainStartupLock === true);
  assert.ok(!events.some(args => ['stop', 'rm'].includes(args[0])));
  assert.equal(JSON.parse(await readFile(receipt)).cid, cid);
});

test('a changed receipt prevents start and stays unresolved after containment', async t => {
  const { receipt, events, options } = await fixture(t);
  await assert.rejects(runRecordedDockerJob({ ...options, afterCreate: async () => {
    await writeFile(receipt, '{"foreign":true}\n', { mode: 0o600 });
  } }), error => error.message === message && error.retainStartupLock === true);
  assert.ok(!events.some(args => args[0] === 'attach'));
  assert.ok(events.some(args => args[0] === 'stop'));
  assert.equal(await readFile(receipt, 'utf8'), '{"foreign":true}\n');
});

test('failed preflight cleans only its empty owned folder and has no creation intent', async t => {
  const { root, events, options } = await fixture(t);
  await assert.rejects(runRecordedDockerJob({ ...options, beforeCreate: () => { throw new Error('private fixture'); } }),
    error => error.message === message && !error.retainStartupLock);
  assert.deepEqual(events.map(args => args[0]), ['image']); assert.deepEqual(await readdir(root), []);
});
