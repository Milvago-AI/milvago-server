import assert from 'node:assert/strict';
import test from 'node:test';
import { prepareCompactBackupRuntime, checkInitialBackupReadiness } from './backup-runtime.mjs';
import { environment, fixture, composeFixture } from './backup-test-fixtures.mjs';

const invalid = error => error.message === 'Invalid compact backup runtime configuration.';
const unavailable = error => error.message === 'Compact backup runtime preparation is unavailable.';
function input() {
  return { composeArgs: ['-f', '/workspace/compose.yaml', '-f', '/workspace/compose.compact.yaml', '-f', '/workspace/compose.backup.yaml'],
    deployment: environment(), clientMaterial: Buffer.from(JSON.stringify(fixture())) };
}
function runner(records, intercept) {
  const { model } = composeFixture();
  model.services.application = {};
  model.services.identity = {};
  model.services.maintenance = {};
  return (binary, command, options) => {
    records.push({ binary, command, options });
    const alternate = intercept?.(command, options, model);
    if (alternate) return alternate;
    if (command.includes('config')) return { status: 0, stdout: JSON.stringify(model), stderr: '' };
    if (command.includes('binary-digest')) return { status: 0, stdout: environment().nativeDigest + '\n', stderr: '' };
    if (command.includes('exec') && command.includes('psql')) {
      const refused = command.includes('33:33') || command[command.indexOf('-d') + 1] === 'postgres' || command.includes('127.0.0.1');
      return { status: refused ? 2 : 0, stdout: refused ? '' : '1\n', stderr: refused ? 'fixture connection refused' : '' };
    }
    return { status: 0, stdout: '', stderr: '' };
  };
}

test('invalid compact backup inputs cannot reach Docker or forward private material', async () => {
  let count = 0;
  const run = () => { count++; throw new Error('must not be called'); };
  for (const value of [null, [], Buffer.from('PNG'), {}, { ...input(), unknown: true },
    { ...input(), deployment: { ...environment(), image: 'latest' } },
    { ...input(), clientMaterial: Buffer.from([137,80,78,71]) },
    { ...input(), composeArgs: ['down', '--volumes'] }, { ...input(), run: null }]) {
    const supplied = value && Object.getPrototypeOf(value) === Object.prototype ? { ...value, ...(!Object.hasOwn(value, 'run') ? { run } : {}) } : value;
    await assert.rejects(prepareCompactBackupRuntime(supplied), invalid);
  }
  assert.equal(count, 0);
});

test('model and image digest failures precede secret transmission and stopping consumers', async () => {
  for (const kind of ['bad-model', 'malformed-json', 'wrong-digest']) {
    const records = [];
    const run = runner(records, (command, options, model) => {
      if (kind === 'bad-model' && command.includes('config')) model.services['backup-client-bootstrap'].image = 'different:latest';
      if (kind === 'malformed-json' && command.includes('config')) return { status: 0, stdout: 'synthetic-private-invalid-json', stderr: '' };
      if (kind === 'wrong-digest' && command.includes('binary-digest')) return { status: 0, stdout: 'd'.repeat(64) + '\n', stderr: '' };
    });
    await assert.rejects(prepareCompactBackupRuntime({ ...input(), run }), error => invalid(error) || unavailable(error));
    assert.ok(records.every(record => !record.command.includes('stop') && !record.options.input));
  }
});

test('every operational failure stops the sequence without starting application traffic', async () => {
  const matches = [
    c => c.includes('run') && c.includes('backup-client-bootstrap'),
    c => c.includes('run') && c.includes('backup-runtime-install') && !c.includes('binary-digest'),
    c => c.includes('run') && c.includes('backup-credentials-check'),
    c => c.includes('run') && c.includes('backup-spool-prepare'), c => c.includes('stop'),
    c => c.includes('up') && c.at(-1) === 'database', c => c.includes('exec') && c.includes('sh'),
    c => c.includes('exec') && c.includes('psql') && c.includes('33:33'),
    c => c.includes('run') && c.includes('backup-stanza') && !c.includes('check'),
    c => c.includes('run') && c.includes('check'), c => c.includes('up') && c.at(-1) === 'backup-scheduler',
  ];
  for (const match of matches) {
    const records = [];
    let failed = false;
    const run = runner(records, command => {
      if (match(command)) { failed = true; return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' }; }
      if (failed) assert.fail('A command executed after a failed required phase.');
    });
    await assert.rejects(prepareCompactBackupRuntime({ ...input(), run }), unavailable);
    assert.ok(failed);
    assert.ok(records.every(record => !record.command.includes('up') || ['database', 'backup-scheduler'].includes(record.command.at(-1))));
  }
});

test('material is copied, checked before downtime, and absent from arguments or environment', async () => {
  const supplied = input();
  const records = [];
  const run = runner(records, command => { if (command.includes('config')) supplied.clientMaterial.fill(0); });
  const result = await prepareCompactBackupRuntime({ ...supplied, run });
  assert.deepEqual(result.environment, { MILVAGO_BACKUP_IMAGE: environment().image,
    MILVAGO_BACKUP_RUNTIME_ID: environment().nativeDigest, MILVAGO_BACKUP_GENERATION: environment().generation });
  assert.ok(result.configurationPrepared && result.schedulerStarted && result.initialBackupPending);
  assert.equal(result.applicationStarted, false);
  assert.ok(Object.isFrozen(result));
  const bootstrap = records.findIndex(record => record.command.includes('run') && record.command.includes('backup-client-bootstrap'));
  const checked = records.findIndex(record => record.command.includes('run') && record.command.includes('backup-credentials-check'));
  const spool = records.findIndex(record => record.command.includes('run') && record.command.includes('backup-spool-prepare'));
  const stopped = records.findIndex(record => record.command.includes('stop'));
  const database = records.findIndex(record => record.command.includes('up') && record.command.at(-1) === 'database');
  assert.ok(bootstrap > 0 && checked > bootstrap && spool > checked && stopped > spool && database > stopped);
  assert.equal(records[bootstrap].options.input[0], 123);
  for (const record of records) {
    assert.ok(!JSON.stringify(record.command).includes('synthetic-public-parser-fixture-only'));
    assert.ok(!JSON.stringify(record.options.env).includes('synthetic-public-parser-fixture-only'));
  }
  assert.ok(records.some(record => record.command.includes('check') && record.command.includes('backup-stanza')));
  assert.ok(records.find(record => record.command.includes('stop')).command.includes('backup-initial-check'));
});

test('initial readiness rejects invalid inputs without reaching Docker', async () => {
  let count = 0;
  const run = () => { count++; throw new Error('must not be called'); };
  const { clientMaterial, ...supplied } = input();
  for (const value of [null, [], Buffer.from('PNG'), {}, { ...supplied, unknown: true },
    { ...supplied, deployment: { ...environment(), image: 'latest' } },
    { ...supplied, composeArgs: ['down', '--volumes'] }, { ...supplied, run: null }]) {
    const candidate = value && Object.getPrototypeOf(value) === Object.prototype
      ? { ...value, ...(!Object.hasOwn(value, 'run') ? { run } : {}) } : value;
    await assert.rejects(checkInitialBackupReadiness(candidate), invalid);
  }
  assert.equal(count, 0);
  assert.ok(clientMaterial);
});

test('initial provisioning can keep the daemon stopped until its own backup cycle finishes', async () => {
  const records = [];
  const result = await prepareCompactBackupRuntime({ ...input(), startScheduler: false, run: runner(records) });
  assert.equal(result.schedulerStarted, false);
  assert.ok(result.initialBackupPending && result.configurationPrepared && !result.applicationStarted);
  assert.ok(records.every(record => !record.command.includes('up') || record.command.at(-1) === 'database'));
  for (const startScheduler of [null, 0, 'false', [], {}]) {
    await assert.rejects(prepareCompactBackupRuntime({ ...input(), startScheduler, run: () => assert.fail('invalid scheduler flag reached Docker') }), invalid);
  }
});

test('restarts reuse the private volume and refuse missing or invalid credentials before downtime', async () => {
  const { clientMaterial, ...supplied } = input();
  for (const fail of [false, true]) {
    const records = [];
    const run = runner(records, command => {
      if (fail && command.includes('run') && command.includes('backup-credentials-check')) {
        return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' };
      }
    });
    const invocation = { ...supplied, reuseClientMaterial: true, run };
    if (fail) {
      await assert.rejects(prepareCompactBackupRuntime(invocation), unavailable);
      assert.ok(records.every(record => !record.command.includes('stop') && !record.command.includes('up')));
    } else {
      assert.equal((await prepareCompactBackupRuntime(invocation)).applicationStarted, false);
      const checked = records.findIndex(record => record.command.includes('run') && record.command.includes('backup-credentials-check'));
      const stopped = records.findIndex(record => record.command.includes('stop'));
      assert.ok(checked > 0 && stopped > checked);
    }
    assert.ok(records.every(record => !record.command.includes('backup-client-bootstrap')
      && (!record.options.input || record.command.includes('exec'))));
  }
  for (const extra of [{}, { reuseClientMaterial: false }, { reuseClientMaterial: 'true' },
    { clientMaterial, reuseClientMaterial: true }, { clientMaterial: undefined }]) {
    await assert.rejects(prepareCompactBackupRuntime({ ...supplied, ...extra, run: () => assert.fail('invalid reuse reached Docker') }), invalid);
  }
});

test('initial readiness binds its job and always stops it on failure or timeout', async () => {
  const { clientMaterial, ...supplied } = input();
  for (const kind of ['bad-model', 'bad-digest', 'check-fails', 'check-timeout', 'check-throws', 'cleanup-fails', 'success']) {
    const records = [];
    const run = runner(records, (command, options, model) => {
      if (kind === 'bad-model' && command.includes('config')) model.services['backup-initial-check'].image = 'different:latest';
      if (kind === 'bad-digest' && command.includes('binary-digest')) return { status: 0, stdout: 'd'.repeat(64)+'\n', stderr: '' };
      if (command.includes('up')) {
        assert.equal(command.at(-1), 'backup-initial-check');
        assert.ok(command.includes('--no-deps') && command.includes('--exit-code-from'));
        if (kind === 'check-fails') return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' };
        if (kind === 'check-timeout') return { status: null, stdout: '', stderr: '', error: new Error('synthetic-private-diagnostic') };
        if (kind === 'check-throws') throw new Error('synthetic-private-diagnostic');
        return { status: 0, stdout: 'Attaching to fixture\n', stderr: '' };
      }
      if (kind === 'cleanup-fails' && command.includes('stop')) return { status: 1, stdout: '', stderr: 'synthetic-private-diagnostic' };
    });
    if (kind === 'success') {
      const result = await checkInitialBackupReadiness({ ...supplied, run });
      assert.deepEqual(result, { initialBackupsVerified: true, applicationStarted: false, restoreAuthorized: false });
      assert.ok(Object.isFrozen(result));
    } else {
      await assert.rejects(checkInitialBackupReadiness({ ...supplied, run }), error => invalid(error) || unavailable(error));
    }
    if (['bad-model', 'bad-digest'].includes(kind)) {
      assert.ok(records.every(record => !record.command.includes('up') && !record.command.includes('stop')));
    } else {
      assert.deepEqual(records.at(-1).command.slice(-4), ['stop', '--timeout', '15', 'backup-initial-check']);
    }
    assert.ok(records.every(record => !record.options.input && !JSON.stringify(record.command).includes('synthetic-private')));
  }
  assert.ok(clientMaterial);
});
