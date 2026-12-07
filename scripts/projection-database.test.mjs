import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareProjectionDatabase } from './projection-database.mjs';

const config = { composeArgs: ['-f', 'compose.yaml'], role: 'milvago_projector', database: 'milvago', secretVariable: 'PROJECTOR_PASSWORD' };

test('drains old processes before TCP readiness and administrator provisioning', async () => {
  const calls = [];
  await prepareProjectionDatabase({ ...config, run: (command, args, options) => {
    calls.push({ command, args, options });
    return { status: 0, stderr: '' };
  } });
  assert.equal(calls.length, 5);
  assert.ok(calls.every(call => call.command === 'docker'));
  assert.deepEqual(calls[0].args.slice(3), ['stop', 'application', 'projector', 'partitions']);
  assert.deepEqual(calls[1].args.slice(3), ['up', '-d', 'database']);
  assert.deepEqual(calls[2].args.slice(3), ['exec', '-T', 'database', 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'milvago']);
  assert.match(calls[3].options.input, /CREATE ROLE :"projector_role"/);
  assert.match(calls[3].args.join(' '), /MILVAGO_PROJECTOR_PASSWORD="\$PROJECTOR_PASSWORD"/);
  assert.doesNotMatch(calls[3].args.join(' '), /--set=projector_password/);
  assert.match(calls[3].args.join(' '), /ON_ERROR_STOP=1/);
  assert.ok(calls[3].args.includes('milvago_projector'));
  assert.match(calls[4].args.join(' '), /PGPASSWORD="\$PROJECTOR_PASSWORD"/);
  assert.match(calls[4].args.join(' '), /-w -h 127.0.0.1/);
});

test('refuses a stale deployment credential without rotating the existing login', async () => {
  let count = 0;
  await assert.rejects(prepareProjectionDatabase({ ...config, run: () => {
    count++;
    return count === 5 ? { status: 2, stderr: 'synthetic-sensitive-child-output' } : { status: 0 };
  } }), error => error.message.includes('does not accept') && !error.message.includes('synthetic-sensitive'));
  assert.equal(count, 5);
});

test('refuses unsafe parameters before running Docker', async () => {
  for (const bad of [{ role: 'x;drop' }, { secretVariable: 'X;env' }, { database: '../other' }]) {
    await assert.rejects(prepareProjectionDatabase({ ...config, ...bad, run: () => assert.fail('unexpected Docker call') }));
  }
  for (const key of ['role', 'database', 'secretVariable']) {
    for (const value of [undefined, null, 42, {}, []]) {
      await assert.rejects(prepareProjectionDatabase({ ...config, [key]: value, run: () => assert.fail('unexpected Docker call') }));
    }
  }
});

test('does not continue after drain failure and does not expose child output', async () => {
  let count = 0;
  await assert.rejects(prepareProjectionDatabase({ ...config, run: () => {
    count++;
    return { status: 1, stderr: 'synthetic-sensitive-child-output' };
  } }), error => error.message.includes('could not be drained') && !error.message.includes('synthetic-sensitive'));
  assert.equal(count, 1);
});

test('reports a rejected role without starting an application or exposing diagnostics', async () => {
  let count = 0;
  await assert.rejects(prepareProjectionDatabase({ ...config, run: () => {
    count++;
    return count === 4 ? { status: 3, stderr: '42501 synthetic-sensitive-child-output' } : { status: 0 };
  } }), error => error.message.includes('excessive privileges') && !error.message.includes('synthetic-sensitive'));
  assert.equal(count, 4);
});

test('compact upgrades drain maintenance, exports and an interrupted migrator too', async () => {
  const consumers = ['application', 'maintenance', 'exports', 'projector', 'partitions', 'migrate'];
  const calls = [];
  await prepareProjectionDatabase({ ...config, consumers, run: (command, args) => {
    calls.push(args);
    return { status: 0 };
  } });
  assert.deepEqual(calls[0].slice(3), ['stop', ...consumers]);
});

test('consumer lists cannot skip the API or add Docker options', async () => {
  for (const consumers of [null, {}, 'application', [], ['application'],
    ['application', 'projector', 'partitions', '--volumes'],
    ['application', 'projector', 'partitions', {}],
    ['application', 'projector', 'partitions', 'application']]) {
    let calls = 0;
    await assert.rejects(prepareProjectionDatabase({ ...config, consumers, run: () => { calls++; return { status: 0 }; } }));
    assert.equal(calls, 0);
  }
});

test('historical upgrades drain both owner workers before provisioning and stop on failure', async () => {
  const consumers = ['application', 'maintenance', 'exports', 'projector', 'partitions', 'migrate', 'historical-worker', 'historical-maintenance'];
  for (const fails of [false, true]) {
    const calls = [];
    const prepare = () => prepareProjectionDatabase({ ...config, consumers, run: (command, args) => {
      calls.push(args);
      return { status: fails ? 1 : 0 };
    } });
    if (fails) {
      await assert.rejects(prepare);
      assert.equal(calls.length, 1);
    } else await prepare();
    assert.deepEqual(calls[0].slice(3), ['stop', ...consumers]);
  }
});

test('history upgrades drain the schema job and identity maintenance before role preparation', async () => {
  const consumers=['application','projector','partitions','maintenance','exports','migrate','schema-migrate','historical-worker','historical-maintenance','identity-maintenance'];
  const calls=[];
  await prepareProjectionDatabase({...config,consumers,run:(command,args)=>{calls.push(args);return {status:0};}});
  assert.deepEqual(calls[0].slice(3),['stop',...consumers]);
});
