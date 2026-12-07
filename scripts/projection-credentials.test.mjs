import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm, stat, link, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ensureProjectionCredentials } from './projection-credentials.mjs';

async function fixture(t, content) {
  const directory = await mkdtemp(join(tmpdir(), 'projection-env-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'env');
  await writeFile(path, content, { mode: 0o600 });
  return { path, directory };
}

test('adds a dedicated secret while preserving existing bytes and repeated runs', async t => {
  const original = '# synthetic fixture\r\nSESSION_KEY=synthetic-existing-key\r\nCONTENT_KEYS=synthetic-existing-root\r\n';
  const { path } = await fixture(t, original);
  assert.equal(await ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']), true);
  const updated = await readFile(path, 'utf8');
  assert.ok(updated.startsWith(original));
  assert.match(updated, /DB_PROJECTOR_PASSWORD=[a-f0-9]{64}\r\n$/);
  assert.equal(await ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']), false);
  assert.equal(await readFile(path, 'utf8'), updated);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
});

test('fills a blank value without creating duplicates or losing other settings', async t => {
  const { path } = await fixture(t, 'DB_PROJECTOR_PASSWORD=\nOTHER=preserve');
  await ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']);
  const updated = await readFile(path, 'utf8');
  assert.match(updated, /^DB_PROJECTOR_PASSWORD=[a-f0-9]{64}\nOTHER=preserve$/);
});

test('rejects duplicates, unsafe values, invalid keys and oversized files without changing bytes', async t => {
  for (const content of ['DB_PROJECTOR_PASSWORD=one\nDB_PROJECTOR_PASSWORD=two\n', 'DB_PROJECTOR_PASSWORD=short\n', 'X'.repeat(65537)]) {
    const { path } = await fixture(t, content);
    await assert.rejects(ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']));
    assert.equal(await readFile(path, 'utf8'), content);
  }
  const { path } = await fixture(t, 'OTHER=preserve\n');
  for (const keys of [[], ['DB_PROJECTOR_PASSWORD', 'DB_PROJECTOR_PASSWORD'], ['invalid.*key'], [42]]) {
    await assert.rejects(ensureProjectionCredentials(path, keys));
    assert.equal(await readFile(path, 'utf8'), 'OTHER=preserve\n');
  }
});

test('rejects links rather than modifying a different configuration', async t => {
  const { path, directory } = await fixture(t, 'OTHER=preserve\n');
  const hard = join(directory, 'hard');
  await link(path, hard);
  await assert.rejects(ensureProjectionCredentials(hard, ['DB_PROJECTOR_PASSWORD']));
  const symbolic = join(directory, 'symbolic');
  await symlink(path, symbolic);
  await assert.rejects(ensureProjectionCredentials(symbolic, ['DB_PROJECTOR_PASSWORD']));
  assert.equal(await readFile(path, 'utf8'), 'OTHER=preserve\n');
});

test('preserves exported, spaced and quoted deployment credentials', async t => {
  const value = 'a'.repeat(64);
  for (const line of [`export DB_PROJECTOR_PASSWORD=${value}`, ` DB_PROJECTOR_PASSWORD = "${value}" # keep`, `DB_PROJECTOR_PASSWORD='${value}'`]) {
    const { path } = await fixture(t, line + '\r\nOTHER=preserve\r\n');
    const before = await readFile(path, 'utf8');
    assert.equal(await ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']), false);
    assert.equal(await readFile(path, 'utf8'), before);
  }
  const { path } = await fixture(t, `export DB_PROJECTOR_PASSWORD=${value}\nDB_PROJECTOR_PASSWORD=${value}\n`);
  await assert.rejects(ensureProjectionCredentials(path, ['DB_PROJECTOR_PASSWORD']));
});

test('extending a legacy configuration preserves identity accounts and creates distinct durable coordinates', async t => {
  const original = `IDENTITY_DB_PASSWORD=${'d'.repeat(64)}\nDB_ADMIN_PASSWORD=${'b'.repeat(64)}\nSESSION_KEY=preserve-existing-sessions\n`;
  const { path } = await fixture(t, original);
  const keys = ['DB_PROJECTOR_PASSWORD', 'COMMERCIAL_PROJECTOR_PASSWORD', 'IDENTITY_DB_ADMIN_PASSWORD', 'MILVAGO_IDENTITY_INSTANCE'];
  await ensureProjectionCredentials(path, keys);
  const updated = await readFile(path, 'utf8');
  assert.ok(updated.startsWith(original));
  const entries = Object.fromEntries(updated.trim().split('\n').map(line => line.split('=')));
  assert.equal(new Set(keys.map(key => entries[key])).size, keys.length);
  for (const key of keys) assert.match(entries[key], /^[a-f0-9]{64}$/);
  assert.notEqual(entries.IDENTITY_DB_ADMIN_PASSWORD, entries.DB_ADMIN_PASSWORD);
  assert.equal(await ensureProjectionCredentials(path, keys), false);
  assert.equal(await readFile(path, 'utf8'), updated);
});
