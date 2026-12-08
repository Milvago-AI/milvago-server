import assert from 'node:assert/strict';
import test from 'node:test';
import { backupDeploymentEnvironment, prepareBackupClientEnvelope, validateBackupComposeModel } from './backup-deployment.mjs';
import { environment, fixture, composeFixture } from './backup-test-fixtures.mjs';

const invalid = error => error.message === 'Invalid backup deployment configuration.';
const encode = input => Buffer.from(JSON.stringify(input));

test('deployment metadata requires a digest and a new bounded generation', () => {
  for (const image of ['sha256:' + 'a'.repeat(64), 'ghcr.io/fixture/backup:1@sha256:' + 'a'.repeat(64),
    'registry.invalid:5443/fixture/backup@sha256:' + 'a'.repeat(64)]) {
    const result = backupDeploymentEnvironment({ ...environment(), image });
    assert.equal(result.MILVAGO_BACKUP_IMAGE, image);
    assert.ok(Object.isFrozen(result));
    assert.equal(Object.keys(result).length, 3);
  }
  for (const image of ['latest', 'repo:1', '', 'sha256:' + '0'.repeat(64), 'SHA256:' + 'a'.repeat(64),
    'https://repo.invalid/x@sha256:' + 'a'.repeat(64), 'repo/../x@sha256:' + 'a'.repeat(64),
    'repo//x@sha256:' + 'a'.repeat(64), 'repo@sha256:' + 'a'.repeat(64) + '\n', Buffer.from('PNG')]) {
    assert.throws(() => backupDeploymentEnvironment({ ...environment(), image }), invalid);
  }
  for (const field of ['nativeDigest', 'generation']) for (const value of [null, [], '', '0'.repeat(field === 'nativeDigest' ? 64 : 32), 'a'.repeat(129), 'image/png']) {
    assert.throws(() => backupDeploymentEnvironment({ ...environment(), [field]: value }), invalid);
  }
  for (const value of [null, [], 'image/png', {}, { ...environment(), unexpected: true }, Object.create(environment())]) {
    assert.throws(() => backupDeploymentEnvironment(value), invalid);
  }
});

test('client material stays byte-identical and is detached from later caller mutations', () => {
  const raw = encode(fixture());
  const prepared = prepareBackupClientEnvelope(raw);
  assert.deepEqual(prepared, raw);
  raw.fill(0);
  assert.equal(prepared[0], 123);
});

test('media, structural errors, size limits and non-text files are refused without echoing content', () => {
  for (const value of [null, {}, 'image/png', Buffer.from([137,80,78,71]), Buffer.alloc(128*1024+1),
    encode({}), encode({ ...fixture(), unknown: true }), Buffer.from('{}{}'), Buffer.from([255])]) {
    assert.throws(() => prepareBackupClientEnvelope(value), invalid);
  }
  for (const change of [files => { files['extra.key'] = 'synthetic-private'; },
    files => { delete files['repo1-ca.pem']; }, files => { files['repo1-ca.pem'] = { type: 'image/png' }; },
    files => { files['repo1-client.key'] = 'synthetic-private\0'; },
    files => { files['repo1-client.key'] = 'x'.repeat(32769); }, files => { files['repo1-ca.pem'] = ''; }]) {
    const input = fixture(); change(input.files);
    assert.throws(() => prepareBackupClientEnvelope(encode(input)), invalid);
  }
});

test('configuration drift cannot disable TLS, checksums, WAL retention or alter the standard mounts', () => {
  for (const [from, to] of [['checksum-page-error=y', 'checksum-page-error=n'],
    ['repo1-host-type=tls', 'repo1-host-type=ssh'], ['repo1-cipher-type=aes-256-cbc', 'repo1-cipher-type=none'],
    ['repo1-retention-full=35', 'repo1-retention-full=1'], ['/var/lib/pgbackrest/milvago', '/tmp/elsewhere'],
    ['archive-async=y', 'archive-async=n'], ['spool-path=/var/spool/pgbackrest', 'spool-path=/tmp/unknown'],
    ['archive-get-queue-max=32MiB', 'archive-get-queue-max=1GiB'], ['io-timeout=10', 'io-timeout=600'],
    ['pg1-user=milvago_backup', 'pg1-user=postgres'], ['pg1-database=milvago', 'pg1-database=postgres'],
    ['pg1-port=5432', 'pg1-port=5433'], ['repo1-host-port=8432', 'repo1-host-port=08432'],
    ['/run/pgbackrest/repo1-client.key', '/tmp/other.key'], ['repo1.invalid', 'https://repo1.invalid']]) {
    const input = fixture();
    assert.ok(input.files['pgbackrest.conf'].includes(from));
    input.files['pgbackrest.conf'] = input.files['pgbackrest.conf'].replace(from, to);
    assert.throws(() => prepareBackupClientEnvelope(encode(input)), invalid);
  }
  for (const suffix of ['\narchive-push-queue-max=1MiB\n', '\n[global:backup]\nchecksum-page=n\n',
    '\npg1-user=postgres\n', '\ninclude=/tmp/unknown\n', '\n# noncanonical\n']) {
    const input = fixture(); input.files['pgbackrest.conf'] += suffix;
    assert.throws(() => prepareBackupClientEnvelope(encode(input)), invalid);
  }
});


test('effective model binds the native runtime and private material to their generation', () => {
  const { model, metadata } = composeFixture();
  const checked = validateBackupComposeModel(model, metadata);
  assert.equal(checked.project, model.name);
  assert.equal(checked.volumeNames['backup-client-material'], model.volumes['backup-client-material'].name);
  assert.ok(Object.isFrozen(checked) && Object.isFrozen(checked.volumeNames));
  model.services['backup-client-bootstrap'].entrypoint = null;
  assert.equal(validateBackupComposeModel(model, metadata).project, model.name);
});

test('a readonly PostgreSQL module requires explicit matching support coordinates and preserves the backup command', () => {
  const { model, metadata } = composeFixture(), digest = 'a'.repeat(64);
  const support = { completed: true, bundleDigest: digest, volume: model.name + '_postgres_native_' + digest };
  model.volumes['postgres-native-support'] = { external: true, name: support.volume };
  model.services.database.volumes.push({ type: 'volume', source: 'postgres-native-support',
    target: '/opt/milvago/postgres/extension', read_only: true, volume: { nocopy: true } });
  const before = JSON.stringify(model);
  assert.throws(() => validateBackupComposeModel(model, metadata), invalid);
  assert.equal(validateBackupComposeModel(model, metadata, support).project, model.name);
  assert.equal(JSON.stringify(model), before);
  assert.throws(() => validateBackupComposeModel(model, metadata, { ...support, bundleDigest: 'b'.repeat(64) }), invalid);
});

test('native support admission never exempts a backup mount, archive command or writable module alias', () => {
  for (const change of [
    model => { model.services.database.volumes.at(-1).read_only = false; },
    model => { model.services.database.volumes.at(-1).volume.nocopy = false; },
    model => { model.services.database.command = ['postgres']; },
    model => { model.services.database.volumes.push({ type: 'bind', source: '/private', target: '/extra' }); },
    model => { model.services.application = { volumes: [{ type: 'volume', source: 'postgres-native-support', target: '/module' }] }; },
    model => { model.volumes.alias = { external: true, name: model.volumes['postgres-native-support'].name };
      model.services.database.volumes.push({ type: 'volume', source: 'alias', target: '/writable-module' }); },
  ]) {
    const { model, metadata } = composeFixture(), digest = 'a'.repeat(64);
    const support = { completed: true, bundleDigest: digest, volume: model.name + '_postgres_native_' + digest };
    model.volumes['postgres-native-support'] = { external: true, name: support.volume };
    model.services.database.volumes.push({ type: 'volume', source: 'postgres-native-support',
      target: '/opt/milvago/postgres/extension', read_only: true, volume: { nocopy: true } });
    change(model); assert.throws(() => validateBackupComposeModel(model, metadata, support), invalid);
  }
});

test('effective model rejects privilege, mount, archive or generation changes before transmission', () => {
  const changes = [
    m => { delete m.services['backup-credentials-check']; },
    m => { m.services['backup-client-bootstrap'].image = 'different:latest'; },
    m => { m.services['backup-client-bootstrap'].user = '0:0'; },
    m => { m.services['backup-client-bootstrap'].entrypoint = ['/bin/sh']; },
    m => { m.services['backup-client-bootstrap'].entrypoint = []; },
    m => { m.services['backup-client-bootstrap'].network_mode = 'host'; },
    m => { m.services['backup-client-bootstrap'].environment = { SYNTHETIC_PRIVATE: 'must-not-be-echoed' }; },
    m => { m.services['backup-client-bootstrap'].use_api_socket = true; },
    m => { m.services['backup-initial-check'].restart = 'always'; },
    m => { m.services['backup-initial-cycle'].restart = 'always'; },
    m => { m.services['backup-initial-cycle'].volumes[0].read_only = false; },
    m => { m.services['backup-initial-cycle'].network_mode = 'host'; },
    m => { m.services['backup-client-bootstrap'].volumes_from = ['unknown']; },
    m => { m.services['backup-client-bootstrap'].tmpfs = ['/run/pgbackrest:rw']; },
    m => { m.services['backup-spool-prepare'].volumes[0].source = 'unknown'; },
    m => { m.services['backup-client-bootstrap'].privileged = true; },
    m => { m.services['backup-scheduler'].cap_add = ['SYS_ADMIN']; },
    m => { m.services['backup-scheduler'].pre_stop = [{ command: ['unknown'] }]; },
    m => { m.services['backup-scheduler'].volumes[0].read_only = false; },
    m => { m.services['backup-scheduler'].volumes.push({ type: 'bind', source: '/var/run/docker.sock', target: '/socket' }); },
    m => { m.services['backup-metrics'].volumes = [null]; },
    m => { m.services['backup-stanza'].volumes[0].volume.nocopy = false; },
    m => { m.volumes['backup-client-material'].name = 'different-client-generation'; },
    m => { m.volumes['backup-runtime-public'].external = true; },
    m => { m.volumes['backup-client-material'].driver_opts = { type: 'none', device: '/other', o: 'bind' }; },
    m => { m.volumes['backup-archive-spool'].external = true; },
    m => { m.services['backup-scheduler'].deploy = { replicas: 99 }; },
    m => { m.networks['backup-egress'].driver = 'host'; },
    m => { m.networks['backup-egress'].name = 'foreign-network'; },
    m => { m.networks['backup-egress'].driver_opts = { bridge: 'foreign' }; },
    m => { m.services.database.volumes[0].type = 'bind'; },
    m => { m.services.database.image = 'different:latest'; },
    m => { m.services.database.entrypoint = []; },
    m => { m.services.database.use_api_socket = true; },
    m => { m.services.database.environment = { PGDATA: '/different-cluster' }; },
    m => { m.services.database.volumes[0].read_only = true; },
    m => { m.services.database.volumes.at(-1).read_only = true; },
    m => { m.services.database.volumes.push({ type: 'bind', source: '/unknown', target: '/run/pgbackrest/pgbackrest.conf' }); },
    m => { m.services.database.volumes.push({ type: 'bind', source: '/var/run/docker.sock', target: '/socket' }); },
    m => { m.services.database.configs = [{ source: 'unknown', target: '/run/pgbackrest/pgbackrest.conf' }]; },
    m => { m.services.database.tmpfs = {}; },
    m => { m.services.database.tmpfs = ['/var/spool/pgbackrest:rw']; },
    m => { m.services.database.volumes[1].source = 'different-socket'; },
    m => { m.services.database.command[m.services.database.command.length - 1] = 'archive_command=true'; },
    m => { m.services.database.command.push('-c', 'archive_command=true'); },
  ];
  for (const change of changes) {
    const { model, metadata } = composeFixture(); change(model);
    assert.throws(() => validateBackupComposeModel(model, metadata), invalid);
  }
});

test('backup startup rejects duplicate overrides of durability, resource limits and private statistics',()=>{
  for(const setting of ['fsync=off','full_page_writes=off','synchronous_commit=off',
    'temp_file_limit=-1','work_mem=4GB','shared_preload_libraries=auto_explain',
    'pg_stat_statements.track_utility=on']) {
    const {model,metadata}=composeFixture();
    // PostgreSQL applies the last duplicate -c value. Admission must inspect
    // the complete command rather than accepting the expected prefix alone.
    model.services.database.command.push('-c',setting);
    assert.throws(()=>validateBackupComposeModel(model,metadata),invalid);
  }
});

test('one-shot backup output is never persisted while scheduler logs retain strict local bounds',()=>{
  const original=composeFixture();
  for(const [name,service] of Object.entries(original.model.services)) {
    if(!name.startsWith('backup-')||name==='backup-scheduler')continue;
    assert.equal(service.logging.driver,'none');
    for(const logging of [undefined,null,[], 'image/png', {driver:'local'},{driver:'json-file'},
      {driver:'none',options:{tag:'synthetic-private-marker'}},{driver:'none',options:[]},{driver:'none',extra:true}]) {
      const {model,metadata}=composeFixture();model.services[name].logging=logging;
      assert.throws(()=>validateBackupComposeModel(model,metadata),invalid);
    }
    const {model,metadata}=composeFixture();model.services[name].logging={driver:'none',options:{}};
    assert.equal(validateBackupComposeModel(model,metadata).project,model.name);
  }
  for(const logging of [{driver:'none'},{driver:'local'},{driver:'json-file',options:{}},
    {driver:'local',options:{'max-size':'0','max-file':'1',compress:'false'}},
    {driver:'local',options:{'max-size':'4m','max-file':'99',compress:'false'}},
    {driver:'local',options:{'max-size':'4m','max-file':'1',compress:'false',tag:'synthetic-private-marker'}}]) {
    const {model,metadata}=composeFixture();model.services['backup-scheduler'].logging=logging;
    assert.throws(()=>validateBackupComposeModel(model,metadata),invalid);
  }
});

test('managed backups refuse the previous vulnerable database release and mismatched tag or digest',()=>{
  for(const image of [
    'postgres:18.6@sha256:bd5dfa494a5a259704365813dbfa5fa6b3e69be7348d43b547f540c730478583',
    'postgres:19.0-trixie',
    'postgres:19.0-trixie@sha256:bd5dfa494a5a259704365813dbfa5fa6b3e69be7348d43b547f540c730478583']){
    const {model,metadata}=composeFixture();model.services.database.image=image;
    assert.throws(()=>validateBackupComposeModel(model,metadata),invalid);
  }
});
