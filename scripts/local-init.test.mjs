import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, copyFile, readFile, writeFile, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

async function installation(check) {
  const root = await mkdtemp(join(tmpdir(), 'milvago-community-init-'));
  try {
    await mkdir(join(root, 'scripts'));
    for (const name of ['local-init', 'local-backup-startup', 'identity-flows', 'projection-credentials',
      'projection-database', 'compact-runtime', 'postgres-operations', 'identity-storage-model', 'identity-storage-job', 'recorded-docker-job',
      'postgres-native-startup', 'postgres-native-job', 'postgres-native-model', 'backup-authentication',
      'backup-deployment', 'backup-runtime', 'pgbackrest-policy']) {
      await copyFile(new URL(name + '.mjs', import.meta.url), join(root, 'scripts', name + '.mjs'));
    }
    const execute = () => spawnSync(process.execPath, ['scripts/local-init.mjs'], { cwd: root,
      env: { PATH: '/unavailable', HOME: root, TMPDIR: root }, encoding: 'utf8', timeout: 5000, maxBuffer: 32768 });
    await check(root, execute);
  } finally { await rm(root, { recursive: true, force: true }); }
}

test('actual Community initialization persists separate identity coordinates across retries', () => installation(async (root, execute) => {
  const first = execute(); assert.equal(first.status, 0, first.stderr);
  const original = await readFile(join(root, '.env'));
  const realm = await readFile(join(root, '.local/generated/realm.json'));
  const [consoleClient, management] = JSON.parse(realm).clients;
  assert.equal(management.clientId, 'milvago-management');
  assert.equal(management.serviceAccountsEnabled, true);
  assert.deepEqual(management.defaultClientScopes, ['basic', 'roles', 'kc-admin-api']);
  assert.ok(!consoleClient.defaultClientScopes.includes('kc-admin-api'));
  const fields = Object.fromEntries(original.toString('utf8').trim().split('\n').map(line => line.split('=')));
  assert.match(fields.MILVAGO_IDENTITY_INSTANCE, /^[a-f0-9]{64}$/);
  assert.match(fields.IDENTITY_DB_ADMIN_PASSWORD, /^[a-f0-9]{64}$/);
  assert.equal(new Set([fields.DB_ADMIN_PASSWORD, fields.IDENTITY_DB_ADMIN_PASSWORD, fields.IDENTITY_DB_PASSWORD]).size, 3);
  for (const value of [fields.IDENTITY_DB_ADMIN_PASSWORD, fields.IDENTITY_DB_PASSWORD, fields.SESSION_KEY]) {
    assert.ok(!(first.stdout + first.stderr).includes(value));
  }
  const second = execute(); assert.equal(second.status, 0, second.stderr);
  assert.deepEqual(await readFile(join(root, '.env')), original);
  assert.deepEqual(await readFile(join(root, '.local/generated/realm.json')), realm);
}));

test('actual Community upgrade extends a legacy environment without replacing its identity or session material', () => installation(async (root, execute) => {
  const before = `DB_ADMIN_PASSWORD=${'b'.repeat(64)}\nIDENTITY_DB_PASSWORD=${'d'.repeat(64)}\nSESSION_KEY=preserve-existing-session\n`;
  await writeFile(join(root, '.env'), before, { mode: 0o600 });
  const first = execute(); assert.equal(first.status, 0, first.stderr);
  const after = await readFile(join(root, '.env'), 'utf8'); assert.ok(after.startsWith(before));
  for (const key of ['IDENTITY_DB_ADMIN_PASSWORD', 'MILVAGO_IDENTITY_INSTANCE', 'DB_PROJECTOR_PASSWORD']) {
    assert.match(after, new RegExp('^' + key + '=[a-f0-9]{64}$', 'm'));
  }
  await assert.rejects(readFile(join(root, '.local/generated/realm.json')), { code: 'ENOENT' });
  assert.equal(execute().status, 0);
  assert.equal(await readFile(join(root, '.env'), 'utf8'), after);
}));
