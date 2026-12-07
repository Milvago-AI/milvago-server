import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, writeFile, mkdir, rm, symlink, link, lstat, chmod } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import { withLocalBackupStartup } from './local-backup-startup.mjs';
import { environment, fixture, composeFixture } from './backup-test-fixtures.mjs';

const unavailable = error => error.message === 'Local backup startup is unavailable; application startup remains blocked.';
const composeArgs = ['-f', '/workspace/compose.yaml', '-f', '/workspace/compose.compact.yaml'];
const trusted = ['--trust-local-backup-image'];
const stateName = 'backup-initialized.json';
async function workspace(run) {
  const directory = await mkdtemp(join(tmpdir(), 'milvago-backup-start-'));
  try { await run(directory); } finally { await rm(directory, { recursive: true, force: true }); }
}
const saveDeployment = directory => writeFile(join(directory, 'backup-deployment.json'), JSON.stringify(environment()));

test('local startup cannot bypass a production backup state directory, file or dangling link', () => workspace(async directory => {
  const local = join(directory, 'generated'), marker = join(directory, 'production-backup');
  await mkdir(local);
  for (const create of [() => mkdir(marker), () => writeFile(marker, 'corrupt'), () => symlink(join(directory, 'absent'), marker)]) {
    await create();
    for (const argv of [[], trusted]) {
      await assert.rejects(withLocalBackupStartup({ directory: local, composeArgs, argv,
        run: () => assert.fail('production state reached local Docker'), start: () => assert.fail('production archive overlay bypassed') }), unavailable);
    }
    await rm(marker, { recursive: true });
  }
}));
function runner(records, intercept) {
  const { model } = composeFixture();
  model.services.application = {};
  model.services.identity = {};
  return (binary, command, options) => {
    records.push({ binary, command, options });
    const alternative = intercept?.(command, options);
    if (alternative) return alternative;
    if (command.includes('config')) return { status: 0, stdout: JSON.stringify(model), stderr: '' };
    if (command.includes('binary-digest')) return { status: 0, stdout: environment().nativeDigest + '\n', stderr: '' };
    if (command.includes('exec') && command.includes('psql')) {
      const refused = command.includes('33:33') || command[command.indexOf('-d') + 1] === 'postgres' || command.includes('127.0.0.1');
      return { status: refused ? 2 : 0, stdout: refused ? '' : '1\n', stderr: refused ? 'fixture connection refused' : '' };
    }
    return { status: 0, stdout: '', stderr: '' };
  };
}

test('ordinary local startup stays serialized through the application callback', () => workspace(async directory => {
  let release, entered;
  const arrived = new Promise(resolve => { entered = resolve; });
  const pending = withLocalBackupStartup({ directory, composeArgs, argv: [], run: () => assert.fail('unexpected Docker'),
    start: async context => {
      assert.deepEqual(context.composeArgs, composeArgs);
      entered();
      await new Promise(resolve => { release = resolve; });
      return 'started';
    } });
  await arrived;
  try {
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], start: () => assert.fail('concurrent startup') }), unavailable);
    assert.ok((await lstat(join(directory, 'startup.lock'))).isDirectory());
  } finally { release(); }
  assert.equal(await pending, 'started');
  await assert.rejects(lstat(join(directory, 'startup.lock')), { code: 'ENOENT' });
}));

test('an uncontained callback worker retains the startup lock and blocks a subsequent initializer', () => workspace(async directory => {
  await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], run: () => assert.fail('unexpected Docker'),
    start: () => { const error = Error('synthetic containment failure'); error.retainStartupLock = true; throw error; } }), unavailable);
  assert.ok((await lstat(join(directory, 'startup.lock'))).isDirectory());
  await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], run: () => assert.fail('uncontained worker bypassed'),
    start: () => assert.fail('uncontained worker bypassed') }), unavailable);
}));

test('missing deployment cannot discard an existing provisioning state or bootstrap request', () => workspace(async directory => {
  for (const argv of [trusted, ['--backup-bootstrap']]) {
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv, start: () => assert.fail('unexpected startup') }), unavailable);
  }
  await writeFile(join(directory, stateName), '{}');
  await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], start: () => assert.fail('state discarded') }), unavailable);
}));

test('a local image requires explicit trust before any Docker call or state write', () => workspace(async directory => {
  await saveDeployment(directory);
  await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], run: () => assert.fail('untrusted image'), start: () => assert.fail('unexpected startup') }), unavailable);
  await assert.rejects(readFile(join(directory, stateName)), { code: 'ENOENT' });
}));

test('bootstrap preserves private bytes, persists pending before Docker and verifies before application startup', () => workspace(async directory => {
  await saveDeployment(directory);
  const records = [];
  const material = Buffer.from(JSON.stringify(fixture(), null, 2) + '\n');
  let started = false;
  const run = runner(records);
  await withLocalBackupStartup({ directory, composeArgs, argv: [...trusted, '--backup-bootstrap'], stdin: Readable.from([material]),
    run: (binary, command, options) => {
      if (command.includes('backup-client-bootstrap')) assert.deepEqual(options.input, material);
      return run(binary, command, options);
    }, start: async context => {
      started = true;
      assert.ok(context.composeArgs.some(value => value.endsWith('compose.backup.yaml')));
      assert.equal(JSON.parse(await readFile(join(directory, stateName), 'utf8')).phase, 'verified');
    } });
  assert.ok(started);
  const cycle = records.findIndex(record => record.command.includes('up') && record.command.at(-1) === 'backup-initial-cycle');
  const verified = records.findIndex(record => record.command.includes('up') && record.command.at(-1) === 'backup-initial-check');
  assert.ok(cycle > 0 && verified > cycle);
  for (const record of records) {
    assert.ok(!JSON.stringify(record.command).includes('synthetic-public-parser-fixture-only'));
    assert.ok(!JSON.stringify(record.options.env).includes('synthetic-public-parser-fixture-only'));
  }
}));

test('a failed initial verification remains pending and the next attempt reuses keys and rechecks', () => workspace(async directory => {
  await saveDeployment(directory);
  const records = [];
  let fail = true;
  const run = runner(records, command => {
    if (fail && command.includes('up') && command.at(-1) === 'backup-initial-check') {
      return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' };
    }
  });
  const base = { directory, composeArgs, argv: trusted, run, start: () => 'started' };
  await assert.rejects(withLocalBackupStartup({ ...base, start: () => assert.fail('failed gate started API') }), unavailable);
  assert.equal(JSON.parse(await readFile(join(directory, stateName), 'utf8')).phase, 'pending');
  fail = false;
  assert.equal(await withLocalBackupStartup(base), 'started');
  assert.ok(records.every(record => !record.command.includes('backup-client-bootstrap')));
  assert.equal(records.filter(record => record.command.includes('up') && record.command.at(-1) === 'backup-initial-check').length, 2);
}));

test('verified ordinary restarts reuse keys without repeating full file verification', () => workspace(async directory => {
  await saveDeployment(directory);
  const records = [];
  const base = { directory, composeArgs, argv: trusted, run: runner(records), start: () => 'started' };
  await withLocalBackupStartup(base);
  records.length = 0;
  assert.equal(await withLocalBackupStartup(base), 'started');
  assert.ok(records.some(record => record.command.includes('backup-credentials-check')));
  assert.ok(records.every(record => !record.command.includes('backup-client-bootstrap')
    && !(record.command.includes('up') && record.command.at(-1) === 'backup-initial-cycle')
    && !(record.command.includes('up') && record.command.at(-1) === 'backup-initial-check')));
  await assert.rejects(withLocalBackupStartup({ ...base, argv: [...trusted, '--backup-bootstrap'] }), unavailable);
}));

test('damaged, foreign or changed deployment states cannot reach Docker', () => workspace(async directory => {
  await saveDeployment(directory);
  const identity = JSON.stringify(environment());
  for (const value of ['PNG', '[]', '{}', JSON.stringify({ version: 1, phase: 'verified', deployment: identity, extra: true }) + '\n',
    JSON.stringify({ version: 1, phase: 'verified', deployment: 'different' }) + '\n',
    JSON.stringify({ version: 1, phase: 'unknown', deployment: identity }) + '\n']) {
    await writeFile(join(directory, stateName), value);
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: trusted, run: () => assert.fail('invalid state reached Docker'), start: () => assert.fail('unexpected startup') }), unavailable);
  }
}));

test('public configuration rejects media, oversized files, symlinks and hard links', () => workspace(async directory => {
  const path = join(directory, 'backup-deployment.json');
  const base = { directory, composeArgs, argv: trusted, run: () => assert.fail('invalid file reached Docker'), start: () => assert.fail('unexpected startup') };
  for (const value of [Buffer.from([137,80,78,71]), 'x'.repeat(8193), '[]', '{}']) {
    await writeFile(path, value);
    await assert.rejects(withLocalBackupStartup(base), unavailable);
  }
  await rm(path);
  const original = join(directory, 'original.json');
  await writeFile(original, JSON.stringify(environment()));
  await symlink(original, path);
  await assert.rejects(withLocalBackupStartup(base), unavailable);
  await rm(path);
  await link(original, path);
  await assert.rejects(withLocalBackupStartup(base), unavailable);
}));

test('configuration or its directory writable by another local principal blocks image and secret use', () => workspace(async directory => {
  await saveDeployment(directory);
  const base = { directory, composeArgs, argv: trusted, run: () => assert.fail('writable configuration reached Docker'), start: () => assert.fail('unexpected startup') };
  const path = join(directory, 'backup-deployment.json');
  for (const mode of [0o666, 0o664, 0o646]) {
    await chmod(path, mode);
    await assert.rejects(withLocalBackupStartup(base), unavailable);
  }
  await chmod(path, 0o644);
  try {
    for (const mode of [0o777, 0o775, 0o757]) {
      await chmod(directory, mode);
      await assert.rejects(withLocalBackupStartup(base), unavailable);
    }
  } finally { await chmod(directory, 0o700); }
}));

test('empty, oversized and non-text bootstrap input never reaches Docker', () => workspace(async directory => {
  await saveDeployment(directory);
  for (const input of [Buffer.alloc(0), Buffer.alloc(128 * 1024 + 1), Buffer.from([137,80,78,71])]) {
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [...trusted, '--backup-bootstrap'],
      stdin: Readable.from([input]), run: () => assert.fail('invalid material reached Docker'), start: () => assert.fail('unexpected startup') }), unavailable);
    assert.equal(JSON.parse(await readFile(join(directory, stateName), 'utf8')).phase, 'pending');
  }
}));

test('failed cycle or failed scheduler restart cannot start the application', () => workspace(async directory => {
  await saveDeployment(directory);
  for (const failure of ['cycle', 'restart']) {
    await rm(join(directory, stateName), { force: true });
    let verified = false;
    const records = [];
    const run = runner(records, command => {
      if (command.includes('up') && command.at(-1) === 'backup-initial-check') verified = true;
      if ((failure === 'cycle' && command.includes('up') && command.at(-1) === 'backup-initial-cycle')
          || (failure === 'restart' && verified && command.includes('up') && command.at(-1) === 'backup-scheduler')) {
        return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' };
      }
    });
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: trusted, run, start: () => assert.fail('failed operation started API') }), unavailable);
    assert.equal(JSON.parse(await readFile(join(directory, stateName), 'utf8')).phase, failure === 'cycle' ? 'pending' : 'verified');
  }
}));

test('a stale startup lock is preserved for operator inspection', () => workspace(async directory => {
  await mkdir(join(directory, 'startup.lock'));
  await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: [], start: () => assert.fail('stale lock ignored') }), unavailable);
  assert.ok((await lstat(join(directory, 'startup.lock'))).isDirectory());
}));

test('ordinary startup does not acquire the callers input channel', () => workspace(async directory => {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'stdin');
  assert.ok(descriptor?.configurable);
  Object.defineProperty(process, 'stdin', { configurable: true, get() { assert.fail('unused input channel acquired'); } });
  try {
    assert.equal(await withLocalBackupStartup({ directory, composeArgs, argv: [], start: () => 'started' }), 'started');
    await saveDeployment(directory);
    assert.equal(await withLocalBackupStartup({ directory, composeArgs, argv: trusted, run: runner([]), start: () => 'protected' }), 'protected');
  } finally { Object.defineProperty(process, 'stdin', descriptor); }
}));

test('initial cycle failures, timeouts and thrown host errors always stop the owned service', () => workspace(async directory => {
  await saveDeployment(directory);
  for (const kind of ['failure', 'timeout', 'throw']) {
    const records = [];
    const run = runner(records, command => {
      if (command.includes('up') && command.at(-1) === 'backup-initial-cycle') {
        if (kind === 'throw') throw new Error('synthetic-private-diagnostic');
        return { status: kind === 'timeout' ? null : 1, stdout: '', stderr: '',
          ...(kind === 'timeout' ? { error: new Error('synthetic-private-diagnostic') } : {}) };
      }
    });
    await assert.rejects(withLocalBackupStartup({ directory, composeArgs, argv: trusted, run,
      start: () => assert.fail('failed cycle started application') }), unavailable);
    assert.deepEqual(records.at(-1).command.slice(-4), ['stop', '--timeout', '15', 'backup-initial-cycle']);
    assert.equal(JSON.parse(await readFile(join(directory, stateName), 'utf8')).phase, 'pending');
  }
}));
