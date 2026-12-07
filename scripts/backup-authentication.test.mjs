import assert from 'node:assert/strict';
import test from 'node:test';
import { copyFile, mkdir, mkdtemp, readFile, rm, symlink, link, unlink, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { backupAuthenticationScript, prepareBackupAuthentication } from './backup-authentication.mjs';

const names = ['postgres-backup-auth-prepare.sh', 'postgres-backup-auth-preflight.sql',
  'postgres-backup-auth-check.sql', 'postgres-backup-hba.conf', 'postgres-backup-ident.conf', 'postgres-backup-role.sql'];
const unavailable = error => error.message === 'Backup authentication preparation is unavailable.';
const invalid = error => error.message === 'Invalid backup authentication deployment.';
const args = () => ['--project-name', 'fixture-backup', '--project-directory', '/workspace', '-f', '/workspace/compose.yaml'];

test('invalid arguments cannot reach Docker or reinterpret a Compose action', async () => {
  let calls = 0;
  const run = () => { calls++; throw new Error('must not be called'); };
  for (const input of [undefined, null, [], Buffer.from('image/png'), 'image/png',
    Object.create({ composeArgs: args() }), { composeArgs: args(), unknown: true },
    { composeArgs: args(), run: null }, { composeArgs: args(), run: 'image/png' },
    ...[[], ['down', '--volumes'], ['-f', '-'], ['-f', 'https://fixture.invalid/config'],
      ['-f', 'x', '--remove-orphans', 'yes'], ['-f', 'x\nnext'], ['-f', Buffer.from('PNG')],
      ['-f', 'x', '-p', 'ONE'], ['-f', 'x', '-p', 'one', '--project-name', 'two'],
      ['-f', 'x', '--profile', '*'], ['--env-file', 'x'], ['-f']].map(composeArgs => ({ composeArgs, run }))]) {
    await assert.rejects(prepareBackupAuthentication(input), invalid);
  }
  assert.equal(calls, 0);
});

test('setup failure prevents probes and never echoes child diagnostics', async () => {
  for (const result of [{ status: 1, stdout: '', stderr: 'synthetic-private' },
    { status: 0, stdout: 'unexpected output', stderr: '' }, { status: null, stdout: '', stderr: '' },
    { status: 0, stdout: 'x'.repeat(65537), stderr: '' },
    { status: 0, stdout: '', stderr: '', error: new Error('synthetic-private') }]) {
    let calls = 0;
    await assert.rejects(prepareBackupAuthentication({ composeArgs: args(), run: () => { calls++; return result; } }), unavailable);
    assert.equal(calls, 1);
  }
  await assert.rejects(prepareBackupAuthentication({ composeArgs: args(), run: () => { throw new Error('synthetic-private'); } }), unavailable);
});

function fixtureRunner(records, badStatus = 2) {
  return (binary, command, options) => {
    records.push({ binary, command, options });
    if (records.length === 1) return { status: 0, stdout: '', stderr: '' };
    if (records.length === 2) return { status: 0, stdout: '1\n', stderr: '' };
    return { status: badStatus, stdout: badStatus === 0 ? '1\n' : '', stderr: badStatus === 0 ? '' : 'fixture refusal' };
  };
}

test('SQL errors or successful forbidden connections are not login refusals', async () => {
  for (const status of [0, 1, 124, 137]) {
    const records = [];
    await assert.rejects(prepareBackupAuthentication({ composeArgs: args(), run: fixtureRunner(records, status) }), unavailable);
    assert.equal(records.length, 3);
  }
});

test('public staging and all login probes complete without service startup', async () => {
  const records = [];
  const result = await prepareBackupAuthentication({ composeArgs: args(), run: fixtureRunner(records) });
  assert.deepEqual(result, { authenticationPrepared: true, allowedLoginVerified: true, otherLoginsRefused: true });
  assert.ok(Object.isFrozen(result));
  assert.equal(records.length, 5);
  for (const record of records) {
    assert.equal(record.binary, 'docker');
    assert.ok(record.command.includes('exec'));
    assert.ok(record.command.includes('database'));
    assert.ok(!record.command.some(value => ['up', 'start', 'down', 'restart', '--privileged'].includes(value)));
    assert.ok(!Object.hasOwn(record.options, 'env'));
  }
  assert.ok(records[2].command.includes('33:33'));
  assert.ok(records[3].command.includes('postgres'));
  assert.ok(records[4].command.includes('127.0.0.1'));
  const source = records[0].options.input;
  assert.ok(source.indexOf('sh "$stage/postgres-backup-auth-prepare.sh" "$stage"') < source.lastIndexOf('-f "$stage/postgres-backup-role.sql"'));
  assert.ok(Buffer.byteLength(source) <= 131072);
});

test('caller mutation during asynchronous staging cannot change the Docker target', async () => {
  const composeArgs = args();
  const records = [];
  const pending = prepareBackupAuthentication({ composeArgs, run: fixtureRunner(records) });
  composeArgs.splice(0, composeArgs.length, 'down', '--volumes');
  await pending;
  assert.ok(records.every(record => !record.command.includes('down') && record.command.includes('/workspace/compose.yaml')));
});

test('asset reader rejects media, links, FIFOs and oversized public source without hanging', { timeout: 10000 }, async () => {
  for (const kind of ['symlink', 'hardlink', 'fifo', 'directory', 'oversized', 'nul', 'utf8', 'heredoc']) {
    const directory = await mkdtemp(join(process.env.TMPDIR, 'backup-assets-'));
    try {
      await mkdir(join(directory, 'scripts'));
      await mkdir(join(directory, 'deploy'));
      const module = join(directory, 'scripts/backup-authentication.mjs');
      await writeFile(module, await readFile(new URL('./backup-authentication.mjs', import.meta.url)), { mode: 0o600 });
      for (const name of names) await copyFile(new URL('../deploy/' + name, import.meta.url), join(directory, 'deploy', name));
      const target = join(directory, 'deploy', names[0]);
      await unlink(target);
      const outside = join(directory, 'outside');
      await writeFile(outside, 'synthetic-private', { mode: 0o600 });
      if (kind === 'symlink') await symlink(outside, target);
      else if (kind === 'hardlink') await link(outside, target);
      else if (kind === 'fifo') assert.equal(spawnSync('mkfifo', [target]).status, 0);
      else if (kind === 'directory') await mkdir(target);
      else await writeFile(target, kind === 'oversized' ? Buffer.alloc(65537, 120)
        : kind === 'nul' ? Buffer.from([0, 80, 78, 71])
          : kind === 'utf8' ? Buffer.from([137, 80, 78, 71]) : '\nMILVAGO_BACKUP_PUBLIC_ASSET_0\n', { mode: 0o600 });
      const imported = await import(pathToFileURL(module).href);
      await assert.rejects(imported.backupAuthenticationScript(), unavailable);
      assert.equal(await readFile(outside, 'utf8'), 'synthetic-private');
    } finally { await rm(directory, { recursive: true, force: true }); }
  }
});

test('real public source renders deterministically with no staging path supplied by callers', async () => {
  const first = await backupAuthenticationScript();
  assert.equal(first, await backupAuthenticationScript());
  assert.ok(first.includes('mktemp -d /tmp/milvago-backup-auth.XXXXXXXX'));
  assert.ok(first.includes('BEGIN READ ONLY;'));
  assert.ok(first.includes('PASSWORD NULL'));
});
