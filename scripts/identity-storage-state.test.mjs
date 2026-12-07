import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, chmod, readFile, writeFile, rm, symlink, link, unlink, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { coordinateIdentityStorage, parseIdentityStorageObservation, planIdentityStorage } from './identity-storage-state.mjs';

const instance = 'a'.repeat(64);
const observed = (target_state = 'empty', overrides = {}) => Buffer.from(JSON.stringify({ version: 1,
  source_system_id: '111', target_system_id: '222', target_database_oid: 42, target_state, ...overrides }) + '\n');
const ready = () => Buffer.from('{"identity_storage":"ready"}\n');
const statePath = root => join(root, 'identity-storage', 'state.json');
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'identity-state-')); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true })); return root;
}

test('observations reject ambiguous frames and invalid coordinates', () => {
  assert.equal(parseIdentityStorageObservation(observed()).target_state, 'empty');
  for (const bytes of [Buffer.from('null'), Buffer.from('image/png'), Buffer.from(' '.repeat(4097)),
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), observed()]), Buffer.concat([observed(), observed()]),
    Buffer.from(observed().toString().replace('"version":1', '"version":1,"version":1')),
    observed('ready'), observed('empty', { source_system_id: '222' }), observed('empty', { target_database_oid: 1.5 }),
    observed('empty', { target_system_id: '18446744073709551616' })]) {
    assert.throws(() => parseIdentityStorageObservation(bytes), /state is unavailable/);
  }
});

test('an already bound target cannot create a missing external record', async t => {
  const root = await fixture(t); let calls = 0;
  await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed('bound'),
    run: async () => { calls++; return ready(); } }), /state is unavailable/);
  assert.equal(calls, 0);
  await assert.rejects(lstat(join(root, 'identity-storage')), { code: 'ENOENT' });
});

test('pending is durable before prepare and restarts use only check', async t => {
  const root = await fixture(t); const operations = [];
  const run = async operation => {
    const stored = JSON.parse(await readFile(statePath(root), 'utf8'));
    assert.equal(stored.phase, 'pending'); assert.equal(stored.instance, instance);
    assert.equal(Object.keys(stored).sort().join(','), 'instance,phase,source_system_id,target_database_oid,target_system_id,version');
    operations.push(operation); return ready();
  };
  await coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed(), run });
  assert.deepEqual(operations, ['prepare', 'check']);
  assert.equal(JSON.parse(await readFile(statePath(root), 'utf8')).phase, 'ready');
  await coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed('bound'),
    run: async operation => { assert.equal(operation, 'check'); operations.push(operation); return ready(); } });
  assert.deepEqual(operations, ['prepare', 'check', 'check']);
});

test('interrupted preparation retains its binding and resumes without changing identity', async t => {
  const root = await fixture(t);
  await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed(), run: async () => { throw Error('fixture interruption'); } }));
  const before = JSON.parse(await readFile(statePath(root), 'utf8')); assert.equal(before.phase, 'pending');
  const calls = [];
  await coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed('bound'), run: async operation => { calls.push(operation); return ready(); } });
  const after = JSON.parse(await readFile(statePath(root), 'utf8'));
  assert.deepEqual(after, { ...before, phase: 'ready' }); assert.deepEqual(calls, ['prepare', 'check']);
});

test('failure of the independent check never promotes pending to ready', async t => {
  const root = await fixture(t);
  await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed(),
    run: async operation => operation === 'prepare' ? ready() : Buffer.from('not ready') }));
  assert.equal(JSON.parse(await readFile(statePath(root), 'utf8')).phase, 'pending');
});

test('a ready record cannot adopt a different database or instance', async t => {
  const root = await fixture(t);
  await coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed(), run: async () => ready() });
  const before = await readFile(statePath(root)); let calls = 0;
  for (const change of [{ instance: 'b'.repeat(64) }, { value: observed('bound', { target_database_oid: 43 }) }, { value: observed('bound', { source_system_id: '333' }) }, { value: observed('empty') }]) {
    await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: root, instance: change.instance ?? instance,
      observe: async () => change.value ?? observed('bound'), run: async () => { calls++; return ready(); } }));
    assert.deepEqual(await readFile(statePath(root)), before);
  }
  assert.equal(calls, 0);
});

test('state permissions, links and malformed content are refused before a database action', async t => {
  for (const kind of ['permissions', 'hardlink', 'symlink', 'malformed']) {
    const root = await fixture(t);
    await coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed(), run: async () => ready() });
    const path = statePath(root), other = join(root, 'copy');
    if (kind === 'permissions') await chmod(path, 0o666);
    if (kind === 'hardlink') await link(path, other);
    if (kind === 'symlink') { await writeFile(other, await readFile(path), { mode: 0o600 }); await unlink(path); await symlink(other, path); }
    if (kind === 'malformed') await writeFile(path, '{"phase":"ready"}\n');
    let called = false;
    await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: root, instance, observe: async () => observed('bound'), run: async () => { called = true; return ready(); } }));
    assert.equal(called, false);
  }
});

test('competing first installations cannot overwrite the winning instance', async t => {
  const root = await fixture(t); const values = [instance, 'b'.repeat(64)];
  const results = await Promise.allSettled(values.map(value => coordinateIdentityStorage({ allowPrepare: true, directory: root, instance: value,
    observe: async () => observed(), run: async () => ready() })));
  assert.equal(results.filter(row => row.status === 'fulfilled').length, 1);
  const stored = JSON.parse(await readFile(statePath(root), 'utf8'));
  assert.equal(stored.instance, values[results.findIndex(row => row.status === 'fulfilled')]);
  assert.equal(stored.phase, 'ready');
});

test('pure planning rejects unconfirmed state and extra fields', () => {
  const value = parseIdentityStorageObservation(observed());
  assert.equal(planIdentityStorage(instance, value, null).operation, 'prepare');
  assert.throws(() => planIdentityStorage('0'.repeat(64), value, null));
  assert.throws(() => planIdentityStorage(instance, { ...value, ready: true }, null));
});

test('a replaceable ancestor is refused before observing or changing a database', async t => {
  const outer = await fixture(t), inner = join(outer, 'private');
  await mkdir(inner, { mode: 0o700 }); await chmod(outer, 0o777);
  let observedDatabase = false, changedDatabase = false;
  await assert.rejects(coordinateIdentityStorage({ allowPrepare: true, directory: inner, instance,
    observe: async () => { observedDatabase = true; return observed(); },
    run: async () => { changedDatabase = true; return ready(); } }));
  assert.equal(observedDatabase, false); assert.equal(changedDatabase, false);
});

test('ordinary startup cannot create or resume an unfinished installation', async t => {
  const root = await fixture(t); let contacted = false;
  const options = { directory: root, instance, observe: async () => { contacted = true; return observed(); }, run: async () => ready() };
  await assert.rejects(coordinateIdentityStorage(options));
  assert.equal(contacted, false);
  await assert.rejects(coordinateIdentityStorage({ ...options, allowPrepare: true, run: async () => { throw Error('fixture interruption'); } }));
  contacted = false;
  await assert.rejects(coordinateIdentityStorage(options));
  assert.equal(contacted, false);
  assert.equal(JSON.parse(await readFile(statePath(root), 'utf8')).phase, 'pending');
});
