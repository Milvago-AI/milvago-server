import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { preparePostgresOperations } from './postgres-operations.mjs';

const composeArgs = ['-f', 'compose.yaml'];
const image = 'postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e';
const ready = 'MILVAGO-POSTGRES-OPERATIONS/1 ready\n';
const model = () => ({ services: { database: { image }, migrate: { environment: {
  MIGRATION_DATABASE_URL: 'postgresql://fixture_migration:synthetic_private_value@database:5432/milvago_test?pool_max_conns=1',
} } } });

test('operations run only against the migrated database with SQL on private stdin', () => {
  const calls = [];
  preparePostgresOperations({ composeArgs, run: (binary, args, options) => {
    calls.push({ binary, args, options });
    return { status: 0, stdout: calls.length === 1 ? JSON.stringify(model()) : ready };
  } });
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0].args, ['compose', ...composeArgs, 'config', '--format', 'json']);
  assert.deepEqual(calls[1].args.slice(0, 10), ['compose', ...composeArgs, 'exec', '-T', '--user', '999:999', 'database', 'sh', '-c']);
  assert.deepEqual(calls[1].args.slice(-2), ['operations-bootstrap', 'milvago_test']);
  assert.ok(!calls[1].args.join(' ').includes('synthetic_private_value'));
  assert.deepEqual(calls[1].options.input, readFileSync(new URL('../deploy/postgres-operations.sql', import.meta.url)));
  assert.deepEqual(calls[1].options.stdio, ['pipe', 'pipe', 'pipe']);
  assert.match(calls[1].args[10], /env -i .*PGPASSWORD="\$POSTGRES_PASSWORD" timeout 25 psql -X -w -qAt/);
  assert.match(calls[1].args[10], /-h 127\.0\.0\.1 -U "\$\{POSTGRES_USER:-postgres\}" -d "\$1"$/);
  assert.ok(calls.every(call => call.binary === 'docker' && call.options.timeout <= 30000 && call.options.maxBuffer <= 262144));
});

test('invalid Compose arguments never launch a process', () => {
  for (const value of [null, {}, 'image.png', [], ['-f'], ['-f', 42], ['-f', '--privileged'],
    ['run', 'database'], ['-f', 'image\n.png'], ['-f', 'x'.repeat(4097)], Array(34).fill('-f')]) {
    assert.throws(() => preparePostgresOperations({ composeArgs: value, run: () => assert.fail('must not launch') }));
  }
});

test('migration DSNs cannot redirect the administrator connection', () => {
  const root = 'postgresql://fixture:synthetic_private_value@database:5432/';
  for (const value of [undefined, null, {}, [], 'image.png', root + 'milvago?host=remote', root + 'milvago?pool_max_conns=1&host=remote',
    root + 'milvago#fragment', root + 'milvago%0a', root + '-option', root + 'a'.repeat(64), root + 'milvago/other',
    root.replace('database', 'remote') + 'milvago', root.replace('5432', '5433') + 'milvago',
    root.replace('postgresql:', 'http:') + 'milvago', 'postgresql://database/milvago', root + 'milvago\n']) {
    const input = model(); input.services.migrate.environment.MIGRATION_DATABASE_URL = value;
    let calls = 0;
    assert.throws(() => preparePostgresOperations({ composeArgs, run: () => {
      calls += 1; return { status: 0, stdout: JSON.stringify(input) };
    } }), error => !error.message.includes('synthetic_private_value'));
    assert.equal(calls, 1);
  }
});

test('unverified database images and execution overrides are refused', () => {
  for (const override of [{ image: 'postgres:latest' }, { image: 'image.png' }, { entrypoint: ['sh'] },
    { network_mode: 'host' }, { privileged: true }, { cap_add: ['SYS_ADMIN'] }]) {
    const input = model(); Object.assign(input.services.database, override);
    let calls = 0;
    assert.throws(() => preparePostgresOperations({ composeArgs, run: () => {
      calls += 1; return { status: 0, stdout: JSON.stringify(input) };
    } }));
    assert.equal(calls, 1);
  }
});

test('malformed, oversized and failed configuration reads do not expose child output', () => {
  for (const output of [null, { status: 1, stderr: 'synthetic_private_value' }, { status: 0, stdout: '{}' },
    { status: 0, stdout: 'image.png' }, { status: 0, stdout: ' '.repeat(262145) },
    { status: 0, stdout: JSON.stringify(model()), error: new Error('synthetic_private_value') }]) {
    let calls = 0;
    assert.throws(() => preparePostgresOperations({ composeArgs, run: () => { calls += 1; return output; } }),
      error => !error.message.includes('synthetic_private_value'));
    assert.equal(calls, 1);
  }
  assert.throws(() => preparePostgresOperations({ composeArgs, run: () => { throw new Error('synthetic_private_value'); } }),
    error => !error.message.includes('synthetic_private_value'));
});

test('only the complete successful readiness frame admits runtime startup', () => {
  for (const output of [null, { status: 1, stdout: ready }, { status: 0, stdout: ready, error: new Error('synthetic_private_value') },
    ...['', ready.trim(), ready + '\n', 'prefix\n' + ready, ready + 'suffix', 'x'.repeat(4097)].map(stdout => ({ status: 0, stdout }))]) {
    let calls = 0;
    assert.throws(() => preparePostgresOperations({ composeArgs, run: () => ++calls === 1
      ? { status: 0, stdout: JSON.stringify(model()) } : output }), error => !error.message.includes('synthetic_private_value'));
    assert.equal(calls, 2);
  }
});
