import test from 'node:test';
import assert from 'node:assert/strict';
import { identityStoragePlacement, identityStoragePrivateInput } from './identity-storage-model.mjs';
import { prepareCompactInfrastructure as prepare } from './compact-runtime.mjs';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';
const prepareCompactInfrastructure = options => prepare({ identityImage: 'sha256:' + 'e'.repeat(64),
  startupLock: '/scratch/startup.lock', runJob: async () => ({ completed: true }), ...options });

test('independent storage returns immutable startup coordinates without credentials', () => {
  const result = identityStoragePlacement(JSON.stringify(independentIdentityModel()));
  assert.deepEqual(result.databases, ['database', 'identity-database']);
  assert.deepEqual(result.stopped, ['application', 'identity']);
  assert.equal(result.gate, 'identity-storage');
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.databases) && Object.isFrozen(result.stopped));
  assert.ok(!JSON.stringify(result).includes('fixture_value'));
});

const changes = [
  m => { m.services.identity.environment.KC_DB_URL = 'jdbc:postgresql://database:5432/milvago_identity'; },
  m => { m.services['identity-database'].volumes[0].source = 'database'; },
  m => { m.volumes['identity-database'].name = m.volumes.database.name; },
  m => { m.services['identity-database'].volumes[0].type = 'bind'; },
  m => { m.services['identity-database'].volumes.push({ type: 'volume', source: 'database', target: '/var/lib/postgresql/18' }); },
  m => { m.services['identity-database'].volumes[0].target = 42; },
  m => { m.services['identity-database'].network_mode = 'container:database'; },
  m => { m.services['identity-database'].privileged = true; },
  m => { m.services['identity-database'].image = 'postgres:unverified'; },
  m => { m.services.identity.environment.KC_DB_URL += '?password=fixture_private'; },
  m => { m.services.identity.environment.KC_DB_URL = 'jdbc:postgresql://fixture_private@identity-database/milvago_identity'; },
  m => { delete m.services.identity.depends_on['identity-storage']; },
  m => { m.services['identity-storage'].restart = 'always'; },
  m => { m.services['identity-storage'].environment.MILVAGO_IDENTITY_TARGET_HOST = 'database'; },
  m => { m.services.application.environment.DATABASE_URL += '?host=identity-database'; },
  m => { m.services.application.environment.DATABASE_URL += '?pool_max_conns=4&pool_max_conns=8'; },
  m => { m.services.application.environment.DATABASE_URL += '?service=fixture_private'; },
  m => { m.services['identity-storage'].volumes[0].source = 'database'; },
  m => { m.volumes['identity-state'].name = m.volumes.database.name; },
  m => { m.volumes['identity-state'].driver_opts = { device: '/fixture' }; },
  m => { m.services['identity-storage'].volumes[0].volume = { nocopy: true }; },
  m => { m.services['identity-storage'].volumes[0].volume = { subpath: 'other-state' }; },
  m => { m.services['identity-storage'].volumes.push({ type: 'bind', source: '/', target: '/host' }); },
  m => { m.services.application.volumes = [{ type: 'volume', source: 'identity-state', target: '/state' }]; },
  m => { m.volumes.alias = { name: m.volumes['identity-state'].name };
    m.services.application.volumes = [{ type: 'volume', source: 'alias', target: '/state' }]; },
  m => { m.services['identity-storage'].entrypoint = ['/fixture']; },
  m => { m.services['identity-storage'].stdin_open = false; },
  m => { m.services['identity-storage'].user = '0'; },
  m => { m.services['identity-storage'].cap_drop = []; },
  m => { m.services['identity-storage'].read_only = false; },
  m => { m.services['identity-storage'].environment.PGPASSWORD = 'fixture_private'; },
  m => { m.services['identity-storage'].environment.MILVAGO_IDENTITY_INSTANCE = '0'.repeat(64); },
  m => { m.services['identity-storage-install'].environment.MILVAGO_IDENTITY_INSTANCE = 'f'.repeat(64); },
  m => { m.services['identity-storage-install'].command = ['check']; },
  m => { delete m.services['identity-storage-install'].profiles; },
  m => { m.services['identity-storage'].profiles = ['identity-install']; },
  m => { m.services['identity-storage-install'].image = 'unreviewed:fixture'; },
  m => { m.services['identity-storage'].logging = { driver: 'json-file' }; },
  m => { m.services['identity-storage'].network_mode = 'host'; },
  m => { m.services['identity-storage'].mem_limit = 0; },
  m => { m.services['identity-storage'].labels = { 'ai.milvago.installation.id': '0'.repeat(32) }; },
  m => { m.services['identity-storage'].labels = { 'ai.milvago.installation.id': 'f'.repeat(32), unknown: 'value' }; },
  m => { m.services['identity-storage'].labels = { 'ai.milvago.installation.id': 'f'.repeat(32), 'ai.milvago.install.owner': 'e'.repeat(32) }; },
  m => { m.services['identity-storage'].container_name = 'mve-identity-storage-' + 'f'.repeat(32) + '-check'; },
  m => { m.services['identity-storage'].memswap_limit = 536870912; },
];
for (const [index, change] of changes.entries()) test(`unsafe identity placement ${index} starts no process`, () => {
  const model = independentIdentityModel(); change(model);
  const calls = [];
  assert.throws(() => prepareCompactInfrastructure({ composeArgs: ['-f', 'compose.yaml'], run: (command, args) => {
    calls.push(args); return { status: 0, stdout: JSON.stringify(model) };
  } }), error => !error.message.includes('fixture_private'));
  assert.equal(calls.length, 1);
  assert.ok(calls[0].includes('config'));
});

test('private frame binds two distinct administrators and the preserved identity credential', () => {
  const model = independentIdentityModel();
  const frame = identityStoragePrivateInput(JSON.stringify(model));
  const input = JSON.parse(frame);
  assert.deepEqual(Object.keys(input), ['version', 'instance', 'source_url', 'target_url']);
  assert.equal(input.version, 1);
  assert.equal(input.instance, 'a'.repeat(64));
  assert.equal(new URL(input.source_url).hostname, 'database');
  assert.equal(new URL(input.source_url).pathname, '/postgres');
  assert.equal(new URL(input.target_url).hostname, 'identity-database');
  assert.equal(new URL(input.target_url).pathname, '/milvago_identity');
  assert.notEqual(new URL(input.target_url).password, new URL(input.source_url).password);
  assert.equal(frame.at(-1), 10);
  assert.ok(!frame.includes('d'.repeat(64)));
});

test('invalid, reused or mismatched credentials never produce a private frame', () => {
  const changes = [
    m => { m.services['identity-database'].environment.POSTGRES_PASSWORD = 'b'.repeat(64); },
    m => { m.services.database.environment.POSTGRES_PASSWORD = 'fixture_private\n'; },
    m => { m.services.database.environment.MILVAGO_IDENTITY_STORAGE = 'legacy'; },
    m => { m.services['identity-database'].environment.POSTGRES_USER = 'other'; },
    m => { m.services.identity.environment.KC_DB_PASSWORD = 'e'.repeat(64); },
    m => { m.services.identity.environment.KC_DB_USERNAME = 'postgres'; },
    m => { m.services['identity-database'].environment.POSTGRES_PASSWORD = 'd'.repeat(64); },
    m => { m.services.database.environment.POSTGRES_PASSWORD = 'd'.repeat(64); },
  ];
  for (const change of changes) {
    const model = independentIdentityModel(); change(model);
    assert.throws(() => identityStoragePrivateInput(JSON.stringify(model)), error => !error.message.includes('fixture_private'));
    let calls = 0;
    assert.throws(() => prepareCompactInfrastructure({ composeArgs: ['-f', 'compose.yaml'],
      run: () => { calls++; return { status: 0, stdout: JSON.stringify(model) }; } }));
    assert.equal(calls, 1);
  }
});

test('proxy is drained with identity before database operations', () => {
  const model = independentIdentityModel(); model.services.proxy = {};
  assert.deepEqual(identityStoragePlacement(JSON.stringify(model)).stopped, ['application', 'proxy', 'identity']);
});

test('ordinary Compose omits the install profile; explicit installation requires it', () => {
  const model = independentIdentityModel();
  delete model.services['identity-storage-install'];
  const raw = JSON.stringify(model);
  assert.equal(identityStoragePlacement(raw).gate, 'identity-storage');
  assert.ok(Buffer.isBuffer(identityStoragePrivateInput(raw)));
  assert.throws(() => identityStoragePlacement(raw, true));
  assert.throws(() => identityStoragePrivateInput(raw, true));
  assert.throws(() => identityStoragePlacement(raw, 'true'));
});

test('production ownership labels are admitted as metadata without altering the private request', () => {
  const model = independentIdentityModel(), before = identityStoragePrivateInput(JSON.stringify(model));
  for (const name of ['identity-storage', 'identity-storage-install']) model.services[name].labels = { 'ai.milvago.installation.id': 'f'.repeat(32) };
  assert.deepEqual(identityStoragePrivateInput(JSON.stringify(model), true), before);
});

test('a production job name and owner bind to the installation while memory and swap stay bounded', () => {
  const model = independentIdentityModel(), expected = identityStoragePrivateInput(JSON.stringify(model));
  for (const [name,mode] of [['identity-storage','check'],['identity-storage-install','install']]) {
    Object.assign(model.services[name], {container_name:'mve-identity-storage-'+'f'.repeat(32)+'-'+mode,
      memswap_limit:268435456, labels:{'ai.milvago.installation.id':'f'.repeat(32),'ai.milvago.install.owner':'f'.repeat(32)}});
  }
  assert.deepEqual(identityStoragePrivateInput(JSON.stringify(model),true),expected);
  model.services['identity-storage'].container_name=model.services['identity-storage-install'].container_name;
  assert.throws(()=>identityStoragePlacement(JSON.stringify(model)));
});

for (const [index, raw] of ['image/png', 'null', '[]', '{}', '{"services":null}', ' '.repeat(262145)].entries()) {
  test(`malformed or oversized model ${index} (${raw.length} bytes) starts no process`, () => {
    const calls = [];
    assert.throws(() => prepareCompactInfrastructure({ composeArgs: ['-f', 'compose.yaml'], run: (_command, args) => {
      calls.push(args); return { status: 0, stdout: raw };
    } }));
    assert.equal(calls.length, 1);
  });
}

for (const failing of [0, 1, 2, 3]) test(`identity startup stops at failed stage ${failing}`, async () => {
  const calls = [];
  await assert.rejects(async () => prepareCompactInfrastructure({ composeArgs: ['-f', 'compose.yaml'], run: (_command, args) => {
    calls.push(args);
    return { status: calls.length - 1 === failing ? 1 : 0, stdout: JSON.stringify(independentIdentityModel()), stderr: 'fixture_private' };
  } }), error => !error.message.includes('fixture_private'));
  assert.equal(calls.length, failing + 1);
  if (failing < 3) assert.ok(!calls.some(args => args.includes('up') && args.at(-1) === 'identity'));
});

test('Compose commands and malformed option pairs are refused before execution', () => {
  for (const args of [['down'], ['-f'], ['-f', '--remove-orphans'], ['-f', 'compose.yaml', 'rm'], ['-f', 'bad\nname']]) {
    let ran = false;
    assert.throws(() => prepareCompactInfrastructure({ composeArgs: args, run: () => { ran = true; return { status: 0 }; } }));
    assert.equal(ran, false);
  }
});

test('identity maintenance and both migration roles are drained before identity storage changes',()=>{
  const model=independentIdentityModel();
  for(const name of ['identity-maintenance','schema-migrate','migrate'])model.services[name]={};
  assert.deepEqual(identityStoragePlacement(JSON.stringify(model)).stopped,
    ['application','identity-maintenance','schema-migrate','migrate','identity']);
});
