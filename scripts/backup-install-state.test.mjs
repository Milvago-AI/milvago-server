import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, chmod, writeFile, readFile, lstat, symlink, link, rm, readdir, copyFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { environment } from './backup-test-fixtures.mjs';
import { planBackupInstallation, acquireBackupInstallation, beginBackupInstallation,
  verifyBackupInstallation, releaseBackupInstallation, configureBackupInstallation } from './backup-install-state.mjs';

const refused = error => error.message === 'Backup installation state is unavailable; application startup remains blocked.';
const encoded = (phase, deployment) => JSON.stringify({ version: 1, phase, deployment: JSON.stringify(deployment) }) + '\n';
const upgraded = () => ({ ...environment(), image: 'sha256:' + 'c'.repeat(64), nativeDigest: 'd'.repeat(64) });
async function workspace(check) {
  const root = await mkdtemp(join(tmpdir(), 'milvago-backup-state-'));
  await chmod(root, 0o700);
  try { await check(root); } finally { await rm(root, { recursive: true, force: true }); }
}

test('fresh, pending retry and verified restart have distinct plans without weakening image identity', () => {
  const deployment = environment();
  assert.deepEqual(planBackupInstallation(deployment, null), { phase: 'pending', writePending: true, upgrade: false });
  for (const phase of ['pending', 'verified']) {
    const plan = planBackupInstallation(deployment, encoded(phase, deployment));
    assert.deepEqual(plan, { phase, writePending: false, upgrade: false });
    assert.ok(Object.isFrozen(plan));
  }
});

test('a software upgrade preserves generation and stages pending while a second target cannot bypass it', () => {
  const previous = environment(), next = upgraded();
  assert.deepEqual(planBackupInstallation(next, encoded('verified', previous)), { phase: 'pending', writePending: true, upgrade: true });
  assert.throws(() => planBackupInstallation(previous, encoded('pending', next)), refused);
  assert.throws(() => planBackupInstallation({ ...next, generation: 'e'.repeat(32) }, encoded('verified', previous)), refused);
  assert.deepEqual(planBackupInstallation(next, encoded('pending', next)), { phase: 'pending', writePending: false, upgrade: false });
});

test('malformed, duplicate, extra, noncanonical and private media cannot become installation state', () => {
  const deployment = environment(), good = encoded('verified', deployment);
  const invalid = [undefined, {}, Buffer.from([137,80,78,71]), '', 'synthetic-private-marker', '{}', good.trim(),
    good + '\n', good.replace('"version":1', '"version":1,"version":1'),
    good.replace('"phase":"verified"', '"phase":"verified","restoreAuthorized":true'),
    good.replace('"phase":"verified"', '"phase":"restored"'), 'x'.repeat(8193),
    JSON.stringify({ version: 1, phase: 'verified', deployment: JSON.stringify({ ...deployment, private: 'synthetic-private-marker' }) }) + '\n'];
  for (const raw of invalid) assert.throws(() => planBackupInstallation(deployment, raw), refused);
});

test('real durable state remains pending until explicit readiness and then reuses the generation on restart', () => workspace(async root => {
  const token = await acquireBackupInstallation(root);
  assert.match(token, /^[0-9a-f]{64}$/);
  const plan = await beginBackupInstallation(root, environment(), token);
  assert.equal(plan.phase, 'pending');
  const path = join(root, 'backup-initialized.json');
  assert.equal(await readFile(path, 'utf8'), encoded('pending', environment()));
  assert.equal((await lstat(path)).mode & 0o7777, 0o600);
  await verifyBackupInstallation(root, environment(), token);
  assert.equal(await readFile(path, 'utf8'), encoded('verified', environment()));
  await releaseBackupInstallation(root, token);
  const second = await acquireBackupInstallation(root);
  assert.notEqual(second, token);
  assert.equal((await beginBackupInstallation(root, environment(), second)).phase, 'verified');
  await releaseBackupInstallation(root, second);
  assert.deepEqual(await readdir(root), ['backup-initialized.json']);
}));

test('an interrupted upgrade keeps its pending target and cannot silently roll back to a verified older image', () => workspace(async root => {
  const token = await acquireBackupInstallation(root), path = join(root, 'backup-initialized.json');
  await beginBackupInstallation(root, environment(), token);
  await verifyBackupInstallation(root, environment(), token);
  assert.equal((await beginBackupInstallation(root, upgraded(), token)).upgrade, true);
  const pending = await readFile(path, 'utf8');
  assert.equal(pending, encoded('pending', upgraded()));
  await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
  await assert.rejects(verifyBackupInstallation(root, environment(), token), refused);
  assert.equal(await readFile(path, 'utf8'), pending);
  await releaseBackupInstallation(root, token);
  const resumed = await acquireBackupInstallation(root);
  assert.equal((await beginBackupInstallation(root, upgraded(), resumed)).phase, 'pending');
  await verifyBackupInstallation(root, upgraded(), resumed);
  assert.equal(await readFile(path, 'utf8'), encoded('verified', upgraded()));
  await releaseBackupInstallation(root, resumed);
}));

test('concurrent installers and stale locks refuse without deleting another owner', () => workspace(async root => {
  const token = await acquireBackupInstallation(root);
  await assert.rejects(acquireBackupInstallation(root), refused);
  for (const bad of [undefined, '', [], 'f'.repeat(64), token + '\n']) {
    await assert.rejects(beginBackupInstallation(root, environment(), bad), refused);
    await assert.rejects(releaseBackupInstallation(root, bad), refused);
  }
  assert.equal(await readFile(join(root, 'startup.lock', 'owner'), 'utf8'), token + '\n');
  await releaseBackupInstallation(root, token);
  await mkdir(join(root, 'startup.lock'), { mode: 0o700 });
  await assert.rejects(acquireBackupInstallation(root), refused);
  await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
}));

test('missing pending state cannot be promoted by calling verify first', () => workspace(async root => {
  const token = await acquireBackupInstallation(root);
  await assert.rejects(verifyBackupInstallation(root, environment(), token), refused);
  assert.deepEqual(await readdir(root), ['startup.lock']);
  await releaseBackupInstallation(root, token);
}));

test('writable, linked or noncanonical anchor directories refuse before any lock is created', () => workspace(async root => {
  const actual = join(root, 'actual');
  await mkdir(actual, { mode: 0o700 });
  const symbolic = join(root, 'symbolic');
  await symlink(actual, symbolic);
  for (const path of [symbolic, symbolic + '/.', actual + '/.', '.', null]) {
    await assert.rejects(acquireBackupInstallation(path), refused);
  }
  for (const mode of [0o755, 0o770, 0o1700]) {
    await chmod(actual, mode);
    await assert.rejects(acquireBackupInstallation(actual), refused);
  }
  await chmod(actual, 0o700);
  assert.deepEqual(await readdir(actual), []);
}));

test('state symlinks, hardlinks, directories, FIFOs and unsafe file modes are refused without overwriting', () => workspace(async root => {
  const token = await acquireBackupInstallation(root), path = join(root, 'backup-initialized.json');
  const original = join(root, 'original');
  await writeFile(original, encoded('verified', environment()), { mode: 0o600 });
  for (const create of [() => symlink(original, path), () => symlink(join(root, 'absent'), path),
    () => link(original, path), () => mkdir(path), async () => {
      const child = spawnSync('/usr/bin/mkfifo', [path], { timeout: 2000, encoding: 'utf8' });
      assert.equal(child.status, 0);
    }]) {
    await create();
    await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
    await rm(path, { recursive: true });
  }
  await writeFile(path, encoded('verified', environment()), { mode: 0o600 });
  for (const mode of [0o644, 0o640, 0o700, 0o4600]) {
    await chmod(path, mode);
    await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
  }
  assert.equal(await readFile(original, 'utf8'), encoded('verified', environment()));
  await releaseBackupInstallation(root, token);
}));

test('lock owner links and malformed owner records cannot release or modify state', () => workspace(async root => {
  const token = await acquireBackupInstallation(root), path = join(root, 'startup.lock', 'owner');
  const copy = join(root, 'copy');
  await writeFile(copy, token + '\n', { mode: 0o600 });
  await rm(path);
  await symlink(copy, path);
  await assert.rejects(releaseBackupInstallation(root, token), refused);
  await rm(path);
  for (const text of ['', token, token + '\n\n', 'synthetic-private-marker']) {
    await writeFile(path, text, { mode: 0o600 });
    await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
  }
  await writeFile(path, token + '\n');
  await releaseBackupInstallation(root, token);
}));

test('a corrupt state and an invalid deployment leave every existing byte unchanged', () => workspace(async root => {
  const token = await acquireBackupInstallation(root), path = join(root, 'backup-initialized.json');
  for (const bytes of [Buffer.from([255]), Buffer.from('synthetic-private-marker'), Buffer.alloc(8193)]) {
    await writeFile(path, bytes, { mode: 0o600 });
    await assert.rejects(beginBackupInstallation(root, environment(), token), refused);
    assert.deepEqual(await readFile(path), bytes);
  }
  await rm(path);
  await assert.rejects(beginBackupInstallation(root, { ...environment(), image: 'not-an-image' }, token), refused);
  assert.deepEqual(await readdir(root), ['startup.lock']);
  await releaseBackupInstallation(root, token);
}));

test('the real CLI refuses unknown commands and extra arguments with a static diagnostic', () => workspace(async root => {
  for (const name of ['backup-install-state.mjs', 'backup-deployment.mjs','postgres-native-model.mjs', 'pgbackrest-policy.mjs']) {
    await copyFile(new URL(name, import.meta.url), join(root, name));
  }
  for (const argv of [['unknown'], ['acquire', 'synthetic-private-marker'], []]) {
    const child = spawnSync(process.execPath, [join(root, 'backup-install-state.mjs'), ...argv], {
      env: { PATH: process.env.PATH, HOME: root, TMPDIR: root }, timeout: 3000, encoding: 'utf8', maxBuffer: 8192,
    });
    assert.equal(child.status, 1);
    assert.equal(child.stdout, '');
    assert.equal(child.stderr, 'Backup installation state is unavailable; application startup remains blocked.\n');
  }
}));

test('configuration reuses only the generation, binds the authenticated release and stages upgrades before database work', () => workspace(async root => {
  const token = await acquireBackupInstallation(root);
  const release = ({ image, nativeDigest }) => ({ image, nativeDigest });
  const fresh = await configureBackupInstallation(root, release(environment()), token);
  assert.match(fresh.deployment.generation, /^[0-9a-f]{32}$/);
  assert.equal(fresh.phase, 'pending');
  const path = join(root, 'backup-deployment.json');
  assert.equal(await readFile(path, 'utf8'), JSON.stringify(fresh.deployment) + '\n');
  await verifyBackupInstallation(root, fresh.deployment, token);
  const next = await configureBackupInstallation(root, release(upgraded()), token);
  assert.equal(next.deployment.generation, fresh.deployment.generation);
  assert.equal(next.upgrade, true);
  const pending = await readFile(join(root, 'backup-initialized.json'), 'utf8');
  await assert.rejects(configureBackupInstallation(root, release(environment()), token), refused);
  await assert.rejects(configureBackupInstallation(root, release(upgraded()), token, 'f'.repeat(32)), refused);
  assert.equal(await readFile(join(root, 'backup-initialized.json'), 'utf8'), pending);
  const retry = await configureBackupInstallation(root, release(upgraded()), token);
  assert.equal(retry.phase, 'pending');
  await rm(path);
  await assert.rejects(configureBackupInstallation(root, release(upgraded()), token), refused);
  await releaseBackupInstallation(root, token);
}));
