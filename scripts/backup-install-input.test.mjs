import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, readFile, chmod, mkdir, symlink, link, rm, copyFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { readBackupClientFile, validateInstallBackupModel } from './backup-install-input.mjs';
import { fixture, environment, composeFixture } from './backup-test-fixtures.mjs';

const unavailable = error => error.message === 'Backup installation input is unavailable.';
async function workspace(check) {
  const root = await mkdtemp(join(tmpdir(), 'milvago-backup-input-'));
  try { await check(root); } finally { await rm(root, { recursive: true, force: true }); }
}
const envelope = () => Buffer.from(JSON.stringify(fixture(), null, 2) + '\n');

test('private client material is returned byte-identically from an owned read-only or read-write private file', () => workspace(async root => {
  const path = join(root, 'client.json'), bytes = envelope();
  await writeFile(path, bytes, { mode: 0o600 });
  for (const mode of [0o400, 0o600]) {
    await chmod(path, mode);
    assert.deepEqual(await readBackupClientFile(path), bytes);
    assert.deepEqual(await readFile(path), bytes);
  }
}));

test('invalid file paths, media, empty data and oversized material refuse without echoing content', () => workspace(async root => {
  for (const path of [null, [], '', 'client.json', 'image/png', '/synthetic\0private']) {
    await assert.rejects(readBackupClientFile(path), unavailable);
  }
  const path = join(root, 'client.json');
  for (const bytes of [Buffer.alloc(0), Buffer.from([137,80,78,71]), Buffer.from('synthetic-private-marker'), Buffer.alloc(128 * 1024 + 1)]) {
    await writeFile(path, bytes, { mode: 0o600 });
    await assert.rejects(readBackupClientFile(path), error => unavailable(error) && !String(error).includes('synthetic-private-marker'));
    assert.deepEqual(await readFile(path), bytes);
  }
}));

test('group access, execute and special bits on a material file are not silently repaired', () => workspace(async root => {
  const path = join(root, 'client.json');
  await writeFile(path, envelope(), { mode: 0o600 });
  for (const mode of [0o644, 0o640, 0o660, 0o700, 0o4600]) {
    await chmod(path, mode);
    await assert.rejects(readBackupClientFile(path), unavailable);
  }
}));

test('links, directories and FIFOs cannot select another private file or hang the reader', () => workspace(async root => {
  const original = join(root, 'original.json');
  await writeFile(original, envelope(), { mode: 0o600 });
  const symbolic = join(root, 'symbolic.json'), hard = join(root, 'hard.json');
  await symlink(original, symbolic);
  await assert.rejects(readBackupClientFile(symbolic), unavailable);
  await link(original, hard);
  await assert.rejects(readBackupClientFile(hard), unavailable);
  const directory = join(root, 'directory');
  await mkdir(directory);
  await assert.rejects(readBackupClientFile(directory), unavailable);
  const fifo = join(root, 'fifo');
  const created = spawnSync('/usr/bin/mkfifo', [fifo], { timeout: 2000, encoding: 'utf8' });
  assert.equal(created.status, 0, created.stderr);
  await assert.rejects(readBackupClientFile(fifo), unavailable);
}));

test('duplicate JSON keys stay present for the independent Go validator instead of becoming a normalized envelope', () => workspace(async root => {
  const files = JSON.stringify(fixture().files);
  const bytes = Buffer.from('{"files":' + files + ',"files":' + files + '}');
  const path = join(root, 'client.json');
  await writeFile(path, bytes, { mode: 0o600 });
  assert.deepEqual(await readBackupClientFile(path), bytes);
}));

test('a valid effective model returns only public coordinates and never another service environment', () => {
  const { model } = composeFixture();
  model.services.application = { environment: { SYNTHETIC_PRIVATE: 'synthetic-private-marker' } };
  const result = validateInstallBackupModel(Buffer.from(JSON.stringify(model)), environment());
  assert.ok(Object.isFrozen(result));
  assert.equal(result.project, model.name);
  assert.ok(!JSON.stringify(result).includes('synthetic-private-marker'));
});

test('model media, overflow, malformed UTF-8 and image or privilege drift refuse with static errors', () => {
  for (const bytes of [null, [], Buffer.from([137,80,78,71]), Buffer.from([255]), Buffer.alloc(262145), Buffer.from('{}')]) {
    assert.throws(() => validateInstallBackupModel(bytes, environment()), unavailable);
  }
  for (const kind of ['image', 'privilege']) {
    const { model } = composeFixture();
    if (kind === 'image') model.services['backup-client-bootstrap'].image = 'synthetic-private-marker';
    else model.services['backup-client-bootstrap'].privileged = true;
    assert.throws(() => validateInstallBackupModel(Buffer.from(JSON.stringify(model)), environment()), error => unavailable(error)
      && !String(error).includes('synthetic-private-marker'));
  }
});

test('the actual model input CLI emits no configuration and refuses malformed or unknown commands', () => workspace(async root => {
  await mkdir(join(root, 'scripts'));
  for (const name of ['backup-install-input.mjs', 'backup-deployment.mjs','postgres-native-model.mjs', 'pgbackrest-policy.mjs']) {
    await copyFile(new URL(name, import.meta.url), join(root, 'scripts', name));
  }
  const { model } = composeFixture();
  model.services.application = { environment: { SYNTHETIC_PRIVATE: 'synthetic-private-marker' } };
  model.services['identity-maintenance'] = {};
  const coordinates = environment();
  const execute = (command, bytes) => spawnSync(process.execPath, ['scripts/backup-install-input.mjs', command], {
    cwd: root, input: bytes, timeout: 5000, encoding: 'utf8', maxBuffer: 16384,
    env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, MILVAGO_BACKUP_IMAGE: coordinates.image,
      MILVAGO_BACKUP_RUNTIME_ID: coordinates.nativeDigest, MILVAGO_BACKUP_GENERATION: coordinates.generation } });
  const good = execute('validate-model', Buffer.from(JSON.stringify(model)));
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.stdout + good.stderr, '');
  const plan = execute('plan-model', Buffer.from(JSON.stringify(model)));
  assert.equal(plan.status, 0, plan.stderr);
  assert.equal(plan.stdout, model.name + '\napplication\nidentity-maintenance\nbackup-scheduler\nbackup-initial-check\nbackup-initial-cycle\n');
  assert.equal(plan.stderr, '');
  assert.ok(!plan.stdout.includes('synthetic-private-marker'));
  for (const [command, bytes] of [['validate-model', Buffer.from('synthetic-private-marker')], ['image/png', undefined]]) {
    const result = execute(command, bytes);
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, 'Backup installation input is unavailable.\n');
  }
}));
