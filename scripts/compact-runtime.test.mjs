import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareCompactInfrastructure as prepare, buildLocalIdentityImage, startCompactRuntime } from './compact-runtime.mjs';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';

const composeArgs = ['-f', 'compose.yaml', '-f', 'compose.compact.yaml'];
const image = 'sha256:' + 'e'.repeat(64);
const operationsReady = 'MILVAGO-POSTGRES-OPERATIONS/1 ready\n';
function operationsModel() {
  const model = independentIdentityModel();
  model.services.migrate = { environment: { MIGRATION_DATABASE_URL: 'postgresql://fixture_migration:fixture_value@database:5432/milvago' } };
  return JSON.stringify(model);
}
const prepareCompactInfrastructure = options => prepare({ identityImage: image, startupLock: '/scratch/startup.lock',
  runJob: async () => ({ completed: true }), ...options });

test('identity and database stay detached before the standalone migration starts', async () => {
  const calls = [];
  const jobs = [];
  const run = (command, args, options) => {
    calls.push({ command, args: args.slice(5), options });
    return { status: 0, stdout: args.includes('exec') ? operationsReady
      : calls.length > 4 ? operationsModel() : JSON.stringify(independentIdentityModel()) };
  };
  await prepareCompactInfrastructure({ composeArgs, run, runJob: async parameters => {
    jobs.push(parameters.mode); assert.equal(calls.length, 3); return { completed: true };
  } });
  startCompactRuntime({ composeArgs, run });
  assert.ok(calls.every(call => call.command === 'docker' && call.options.timeout > 0));
  assert.deepEqual(calls[0].args, ['config', '--format', 'json']);
  assert.deepEqual(calls[1].args, ['stop', '--timeout', '120', 'application', 'identity']);
  assert.deepEqual(calls[2].args, ['up', '-d', '--wait', '--wait-timeout', '180', 'database', 'identity-database']);
  assert.deepEqual(jobs, ['check']);
  assert.deepEqual(calls[3].args, ['up', '-d', '--no-deps', '--wait', '--wait-timeout', '180', 'identity']);
  assert.deepEqual(calls[4].args, ['build', 'migrate']);
  assert.deepEqual(calls[5].args, ['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from', 'migrate', 'migrate']);
  assert.deepEqual(calls[6].args, ['config', '--format', 'json']);
  assert.equal(calls[7].args[0], 'exec');
  assert.deepEqual(calls[8].args, ['up', '-d', '--no-build', '--no-deps', 'application', 'maintenance', 'projector', 'partitions', 'mail']);
});

test('explicit install awaits install and a separate check before identity startup', async () => {
  for (const failure of [null, 'install', 'check']) {
    const events = [];
    const run = (_binary, args) => { events.push(args.at(-1)); return { status: 0, stdout: JSON.stringify(independentIdentityModel()) }; };
    const action = () => prepareCompactInfrastructure({ composeArgs, run, identityMode: 'install', runJob: async ({ mode, image: supplied, lockDirectory }) => {
      assert.equal(supplied, image); assert.equal(lockDirectory, '/scratch/startup.lock');
      events.push(mode); if (mode === failure) throw new Error('Job failed'); return { completed: true };
    } });
    if (failure) await assert.rejects(action); else await action();
    assert.deepEqual(events, ['json', 'identity', 'identity-database', 'install', ...(failure === 'install' ? [] : ['check']), ...(failure ? [] : ['identity'])]);
  }
});

test('the local image is built from the selected Compose service before its immutable ID is accepted', () => {
  const calls = [];
  const result = buildLocalIdentityImage({ composeArgs, run: (_binary, args) => {
    calls.push(args); return { status: 0, stdout: args[0] === 'image' ? image + '\n' : JSON.stringify(independentIdentityModel()) };
  } });
  assert.equal(result, image);
  assert.deepEqual(calls[1].slice(-2), ['build', 'identity-storage']);
  assert.ok(calls.every(args => !args.includes('up') && !args.includes('start')));
  assert.throws(() => buildLocalIdentityImage({ composeArgs, run: (_binary, args) => ({ status: 0,
    stdout: args[0] === 'image' ? 'unverified' : JSON.stringify(independentIdentityModel()) }) }));
});

test('missing job completion never starts identity', async () => {
  const calls = [];
  await assert.rejects(async () => prepareCompactInfrastructure({ composeArgs,
    run: (_binary, args) => { calls.push(args); return { status: 0, stdout: JSON.stringify(independentIdentityModel()) }; },
    runJob: async () => undefined }));
  assert.equal(calls.length, 3);
});

for (const failedStage of [0, 1]) test(`failed stage ${failedStage} never starts the API or background consumers`, () => {
  const calls = [];
  assert.throws(() => startCompactRuntime({ composeArgs, run: (command, args) => {
    calls.push(args);
    return calls.length - 1 === failedStage ? { status: 1, stderr: 'synthetic-private-child-output' } : { status: 0 };
  } }), error => !error.message.includes('synthetic-private-child-output'));
  assert.equal(calls.length, failedStage + 1);
  assert.ok(calls.every(args => !args.includes('application')));
});

test('a failed identity readiness check stops preparation', () => {
  assert.throws(() => prepareCompactInfrastructure({ composeArgs, run: () => ({ status: null, error: new Error('synthetic-private-child-output') }) }),
    error => error.message.includes('could not be inspected') && !error.message.includes('synthetic-private'));
});

test('invalid caller input never launches Docker', () => {
  for (const value of [undefined, null, {}, 'compose.yaml', [], [42], ['x'.repeat(4097)]]) {
    let launched = false;
    assert.throws(() => startCompactRuntime({ composeArgs: value, run: () => { launched = true; return { status: 0 }; } }));
    assert.equal(launched, false);
  }
});

test('runtime startup cannot select the completed migration or arbitrary Compose options', () => {
  for(const services of [null, {}, [], ['application'],
    ['application','maintenance','projector','partitions','migrate'],
    ['application','maintenance','projector','partitions','--remove-orphans'],
    ['application','maintenance','projector','partitions','application']]) {
    let launched = false;
    assert.throws(() => startCompactRuntime({ composeArgs, services, run: () => { launched = true; return {status:0}; } }));
    assert.equal(launched, false);
  }
});

test('Enterprise starts its exporter and proxy without restarting the migration', () => {
  const calls = [];
  const services = ['application','maintenance','projector','partitions','exports','proxy','mail'];
  startCompactRuntime({composeArgs,services,run:(command,args)=>{calls.push(args.slice(5));return {status:0,
    stdout:args.includes('config')?operationsModel():operationsReady};}});
  assert.deepEqual(calls[4],['up','-d','--no-build','--no-deps',...services]);
});

test('history schema preparation precedes bootstrap and all three workers; every failure leaves traffic stopped', () => {
  for (const extra of [[], ['exports', 'proxy', 'mail']]) {
    const services = ['application', 'maintenance', 'projector', 'partitions', ...extra,
      'historical-worker', 'historical-maintenance', 'identity-maintenance'];
    for (const failure of [-1, 0, 1, 2, 3, 4]) {
      const calls = [];
      const start = () => startCompactRuntime({ composeArgs, services, run: (command, args) => {
        calls.push(args.slice(5)); return { status: calls.length - 1 === failure ? 1 : 0,
          stdout: args.includes('config') ? operationsModel() : operationsReady };
      } });
      if (failure === -1) {
        start();
        assert.deepEqual(calls[1], ['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from', 'schema-migrate', 'schema-migrate']);
        assert.deepEqual(calls[2], ['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from', 'migrate', 'migrate']);
        assert.deepEqual(calls[3], ['config', '--format', 'json']);
        assert.equal(calls[4][0], 'exec');
        assert.deepEqual(calls[5], ['up', '-d', '--no-build', '--no-deps', ...services]);
      } else {
        assert.throws(start); assert.equal(calls.length, failure + 1);
        assert.ok(calls.every(args => !args.includes('application')));
      }
    }
  }
});

test('historical workers cannot start without their paired cleanup service', () => {
  for (const single of ['historical-worker', 'historical-maintenance', 'identity-maintenance']) {
    let launched = false;
    assert.throws(() => startCompactRuntime({ composeArgs,
      services: ['application', 'maintenance', 'projector', 'partitions', single],
      run: () => { launched = true; return { status: 0 }; } }));
    assert.equal(launched, false);
  }
});

test('either missing history maintenance worker refuses before any Docker call', () => {
  const all=['application','maintenance','projector','partitions','historical-worker','historical-maintenance','identity-maintenance'];
  for(const absent of all.slice(4))assert.throws(()=>startCompactRuntime({composeArgs, services:all.filter(x=>x!==absent),
    run:()=>assert.fail('incomplete history deployment must not start')}));
});
