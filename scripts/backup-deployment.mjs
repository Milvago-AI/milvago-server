import { renderPgBackRestTLSConfiguration } from './pgbackrest-policy.mjs';
import { verifyPostgresNativeModel } from './postgres-native-model.mjs';

const invalid = () => { throw new Error('Invalid backup deployment configuration.'); };
const materialNames = Object.freeze(['pgbackrest.conf', 'repo1-ca.pem', 'repo1-client.pem', 'repo1-client.key',
  'repo2-ca.pem', 'repo2-client.pem', 'repo2-client.key']);

function object(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Object.keys(value).length !== keys.length
      || keys.some(key => !Object.hasOwn(value, key))) invalid();
}

// These are public deployment coordinates. Authenticating the pinned image
// against the release authority remains the installer's responsibility.
export function backupDeploymentEnvironment(input) {
  object(input, ['image', 'nativeDigest', 'generation']);
  const { image, nativeDigest, generation } = input;
  if (typeof nativeDigest !== 'string' || !/^[0-9a-f]{64}$/.test(nativeDigest) || /^0+$/.test(nativeDigest)
      || typeof generation !== 'string' || !/^[0-9a-f]{32}$/.test(generation) || /^0+$/.test(generation)
      || typeof image !== 'string' || image.length > 512) invalid();
  if (!/^sha256:[0-9a-f]{64}$/.test(image)) {
    const parts = image.split('@sha256:');
    if (parts.length !== 2 || !/^[0-9a-f]{64}$/.test(parts[1]) || !/^[a-z0-9][a-z0-9._:/-]*$/.test(parts[0])
        || parts[0].includes('://') || parts[0].split('/').some(part => !part || part === '.' || part === '..')) invalid();
  }
  if (/sha256:0{64}$/.test(image)) invalid();
  return Object.freeze({ MILVAGO_BACKUP_IMAGE: image, MILVAGO_BACKUP_RUNTIME_ID: nativeDigest,
    MILVAGO_BACKUP_GENERATION: generation });
}

// Validate the standard profile's exact generated configuration before a
// private envelope is sent anywhere. Go independently verifies PKI, ownership,
// duplicate JSON keys and matching retries before writing the material volume.
export function prepareBackupClientEnvelope(input) {
  if (!Buffer.isBuffer(input) || input.length === 0 || input.length > 128 * 1024) invalid();
  const envelope = Buffer.from(input);
  let parsed;
  try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(envelope)); } catch { invalid(); }
  object(parsed, ['files']);
  object(parsed.files, materialNames);
  for (const value of Object.values(parsed.files)) {
    if (typeof value !== 'string' || !value || Buffer.byteLength(value) > 32768 || value.includes('\0')) invalid();
  }
  const config = parsed.files['pgbackrest.conf'];
  const values = new Map();
  for (const line of config.split('\n')) {
    if (line === '' || line === '[global]' || line === '[milvago]') continue;
    const equal = line.indexOf('=');
    if (equal < 1 || values.has(line.slice(0, equal))) invalid();
    values.set(line.slice(0, equal), line.slice(equal + 1));
  }
  const take = key => values.get(key);
  if (take('pg1-path') !== '/var/lib/postgresql/19/docker' || take('pg1-socket-path') !== '/var/run/postgresql'
      || take('pg1-port') !== '5432' || take('pg1-user') !== 'milvago_backup' || take('pg1-database') !== 'milvago') invalid();
  const specification = { stanza: 'milvago', database: { path: take('pg1-path'), socket: take('pg1-socket-path'),
    port: 5432, user: 'milvago_backup', database: 'milvago' }, repositories: [] };
  for (const number of [1, 2]) {
    const prefix = 'repo' + number;
    const port = take(prefix + '-host-port');
    if (typeof port !== 'string' || !/^[0-9]+$/.test(port)
        || take(prefix + '-path') !== '/var/lib/pgbackrest/milvago'
        || take(prefix + '-host-config') !== '/run/pgbackrest/pgbackrest.conf'
        || take(prefix + '-host-ca-file') !== `/run/pgbackrest/repo${number}-ca.pem`
        || take(prefix + '-host-cert-file') !== `/run/pgbackrest/repo${number}-client.pem`
        || take(prefix + '-host-key-file') !== `/run/pgbackrest/repo${number}-client.key`) invalid();
    specification.repositories.push({ host: take(prefix + '-host'), port: Number(port), path: take(prefix + '-path'),
      hostConfigFile: take(prefix + '-host-config'), caFile: take(prefix + '-host-ca-file'),
      clientCertFile: take(prefix + '-host-cert-file'), clientKeyFile: take(prefix + '-host-key-file'),
      cipherKey: take(prefix + '-cipher-pass') });
  }
  let canonical;
  try { canonical = renderPgBackRestTLSConfiguration(specification); } catch { invalid(); }
  if (config !== canonical) invalid();
  return envelope;
}

const postgresImage = 'postgres:19.0-trixie@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8';

function checkDatabaseService(database, command) {
  if (database?.image !== postgresImage
      || database.entrypoint != null || database.privileged || database.use_api_socket || database.volumes_from?.length
      || database.cap_add?.length || database.devices?.length || database.post_start || database.pre_start || database.pre_stop
      || database.configs?.length || database.secrets?.length
      || (database.environment?.PGDATA != null && database.environment.PGDATA !== '/var/lib/postgresql/19/docker')
      || !Array.isArray(database.volumes)
      || database.volumes.filter(mount => mount && mount.target === '/var/lib/postgresql' && mount.type === 'volume' && mount.source === 'database' && !mount.read_only).length !== 1
      || database.volumes.filter(mount => mount && mount.target === '/var/run/postgresql' && mount.type === 'volume'
        && mount.source === 'backup-pg-socket' && !mount.read_only).length !== 1
      || database.volumes.filter(mount => mount && mount.target === '/var/spool/pgbackrest' && mount.type === 'volume'
        && mount.source === 'backup-archive-spool' && !mount.read_only && mount.volume?.nocopy === true).length !== 1
      || JSON.stringify(database.command) !== JSON.stringify(command)) invalid();
}

// The installer serializes configuration writers. This detects stale/mismatched
// Compose overrides before secrets are forwarded, not a hostile Docker admin.
export function validateBackupComposeModel(model, expected, nativeSupport) {
  object(expected, ['MILVAGO_BACKUP_IMAGE', 'MILVAGO_BACKUP_RUNTIME_ID', 'MILVAGO_BACKUP_GENERATION']);
  backupDeploymentEnvironment({ image: expected.MILVAGO_BACKUP_IMAGE, nativeDigest: expected.MILVAGO_BACKUP_RUNTIME_ID,
    generation: expected.MILVAGO_BACKUP_GENERATION });
  if (!model || Object.getPrototypeOf(model) !== Object.prototype || typeof model.name !== 'string'
      || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(model.name) || !model.services || !model.volumes) invalid();
  const names = {
    'backup-client-bootstrap': ['materialize-client-volume'], 'backup-runtime-install': ['install-runtime'],
    'backup-credentials-check': ['check-client'], 'backup-stanza': ['--config=/run/pgbackrest/pgbackrest.conf', '--stanza=milvago', 'stanza-create'],
    'backup-scheduler': ['schedule-backups'], 'backup-metrics': ['backup-metrics'],
    'backup-spool-prepare': ['prepare-archive-spool'],
    'backup-initial-check': ['check-initial-backups'],
    'backup-initial-cycle': ['backup-cycle'],
  };
  const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);
  const mounts = {
    'backup-client-bootstrap': [['backup-client-material', '/var/lib/milvago/pgbackrest/client', false]],
    'backup-runtime-install': [['backup-runtime-public', '/var/lib/milvago/pgbackrest/runtime', false]],
    'backup-credentials-check': [['backup-client-material', '/run/pgbackrest', true]],
    'backup-spool-prepare': [['backup-archive-spool', '/var/lib/milvago/pgbackrest/spool', false]],
    'backup-initial-check': [['database', '/var/lib/postgresql', true], ['backup-pg-socket', '/var/run/postgresql', true], ['backup-client-material', '/run/pgbackrest', true]],
    'backup-initial-cycle': [['database', '/var/lib/postgresql', true], ['backup-pg-socket', '/var/run/postgresql', true],
      ['backup-client-material', '/run/pgbackrest', true], ['backup-schedule', '/var/lib/milvago/pgbackrest/schedule', false]],
    'backup-stanza': [['database', '/var/lib/postgresql', true], ['backup-pg-socket', '/var/run/postgresql', true], ['backup-client-material', '/run/pgbackrest', true]],
    'backup-scheduler': [['database', '/var/lib/postgresql', true], ['backup-pg-socket', '/var/run/postgresql', true],
      ['backup-client-material', '/run/pgbackrest', true], ['backup-schedule', '/var/lib/milvago/pgbackrest/schedule', false]],
    'backup-metrics': [['backup-schedule', '/var/lib/milvago/pgbackrest/schedule', true]],
  };
  const checkMounts = (service, required) => {
    if (!Array.isArray(service.volumes) || service.volumes.length !== required.length) invalid();
    for (const [source, target, readOnly] of required) {
      const found = service.volumes.filter(mount => mount && mount.type === 'volume' && mount.source === source && mount.target === target
        && Boolean(mount.read_only) === readOnly);
      if (found.length !== 1 || (readOnly && found[0].volume?.nocopy !== true)) invalid();
    }
  };
  for (const [name, command] of Object.entries(names)) {
    const service = model.services[name];
    if (!service || service.image !== expected.MILVAGO_BACKUP_IMAGE || service.user !== '999:999' || service.read_only !== true
        || service.restart !== (name === 'backup-scheduler' ? 'unless-stopped' : 'no')
        || !equal(service.command, command) || !equal(service.cap_drop, ['ALL'])
        || !equal(service.security_opt, ['no-new-privileges:true'])
        || (service.environment != null && (Object.getPrototypeOf(service.environment) !== Object.prototype || Object.keys(service.environment).length))
        || service.build || service.privileged || service.use_api_socket || service.cap_add?.length || service.devices?.length
        || service.ports?.length || service.pid || service.ipc || service.userns_mode || service.post_start || service.pre_start || service.pre_stop
        || service.volumes_from?.length || service.configs?.length || service.secrets?.length || service.group_add?.length
        || !equal(service.tmpfs, ['/tmp:rw,nosuid,nodev,noexec,size=128m'])
        || service.env_file || service.provider || (service.scale != null && service.scale !== 1)
        || (service.deploy?.replicas != null && service.deploy.replicas !== 1)) invalid();
    const logging=service.logging, options=logging?.options;
    if(!logging||Object.getPrototypeOf(logging)!==Object.prototype
        ||!['driver','driver,options'].includes(Object.keys(logging).sort().join(','))
        ||(options!==undefined&&(!options||Object.getPrototypeOf(options)!==Object.prototype)))invalid();
    if(name==='backup-scheduler') {
      if(logging.driver!=='local'||!options||Object.keys(options).sort().join(',')!=='compress,max-file,max-size'
          ||options.compress!=='false'||options['max-file']!=='1'||options['max-size']!=='4m')invalid();
    }else if(logging.driver!=='none'||Object.keys(options??{}).length)invalid();
    const entrypoint = name === 'backup-stanza' ? ['/usr/local/bin/pgbackrest'] : undefined;
    if (entrypoint ? !equal(service.entrypoint, entrypoint) : service.entrypoint != null) invalid();
    if (['backup-stanza', 'backup-scheduler', 'backup-initial-check', 'backup-initial-cycle'].includes(name)) {
      if (service.network_mode || !equal(Object.keys(service.networks ?? {}), ['backup-egress'])) invalid();
    } else if (service.network_mode !== 'none' || service.networks) invalid();
    checkMounts(service, mounts[name]);
  }
  const volumeNames = {
    'backup-runtime-public': model.name + '_backup_runtime_' + expected.MILVAGO_BACKUP_RUNTIME_ID,
    'backup-client-material': model.name + '_backup_client_' + expected.MILVAGO_BACKUP_GENERATION,
    'backup-schedule': model.name + '_backup_schedule_' + expected.MILVAGO_BACKUP_GENERATION,
    'backup-archive-spool': model.name + '_backup_spool_' + expected.MILVAGO_BACKUP_GENERATION,
  };
  for (const [key, name] of Object.entries(volumeNames)) {
    const volume = model.volumes[key];
    if (volume?.name !== name || volume?.external || (volume.driver && volume.driver !== 'local')
        || Object.keys(volume.driver_opts ?? {}).length) invalid();
  }
  const network = model.networks?.['backup-egress'];
  if (!network || network.external || (network.driver && network.driver !== 'bridge')
      || (network.name!==undefined&&network.name!==model.name+'_backup-egress')
      || Object.keys(network.driver_opts??{}).length) invalid();
  const database = model.services.database;
  const databaseCommand = ['postgres', '-c', 'max_connections=160', '-c', 'max_locks_per_transaction=1024', '-c', 'multixact_member_buffers=16MB', '-c', 'multixact_offset_buffers=4MB', '-c', 'shared_buffers=1GB', '-c', 'work_mem=16MB', '-c', 'temp_file_limit=256MB', '-c', 'max_wal_size=1GB', '-c', 'wal_compression=lz4', '-c', 'shared_preload_libraries=pg_stat_statements', '-c', 'pg_stat_statements.max=10000', '-c', 'pg_stat_statements.track=all', '-c', 'pg_stat_statements.track_utility=off', '-c', 'pg_stat_statements.track_planning=off', '-c', 'track_io_timing=on', '-c', 'track_wal_io_timing=on', '-c', 'fsync=on', '-c', 'full_page_writes=on', '-c', 'synchronous_commit=on',
    '-c', 'archive_mode=on', '-c', 'archive_timeout=60s', '-c',
    'archive_command=env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp LC_ALL=C /opt/pgbackrest/pgbackrest --config=/run/pgbackrest/pgbackrest.conf --stanza=milvago archive-push "%p"'];
  checkDatabaseService(database, databaseCommand);
  let nativeMount;
  if (nativeSupport !== undefined) {
    object(nativeSupport, ['completed', 'bundleDigest', 'volume']);
    try { verifyPostgresNativeModel(model, nativeSupport); } catch { invalid(); }
    nativeMount = database.volumes.find(mount => mount.target === '/opt/milvago/postgres/extension');
  }
  const reserved = ['/var/lib/postgresql', '/var/run/postgresql', '/var/spool/pgbackrest', '/opt/pgbackrest', '/run/pgbackrest'];
  for (const mount of database.volumes) {
    if (nativeMount && mount === nativeMount) continue;
    if (!mount || typeof mount.target !== 'string' || reserved.some(path => mount.target.startsWith(path + '/'))
        || (!reserved.includes(mount.target) && !(mount.target === '/docker-entrypoint-initdb.d/10-milvago.sh'
          && mount.type === 'bind' && mount.read_only === true))) invalid();
  }
  if (database.tmpfs != null && (!Array.isArray(database.tmpfs)
      || database.tmpfs.some(value => typeof value !== 'string' || value.split(':')[0] !== '/tmp'))) invalid();
  for (const [source, target] of [['backup-runtime-public', '/opt/pgbackrest'], ['backup-client-material', '/run/pgbackrest']]) {
    if (database.volumes.filter(mount => mount && mount.type === 'volume' && mount.source === source && mount.target === target
      && mount.read_only === true && mount.volume?.nocopy === true).length !== 1) invalid();
  }
  return Object.freeze({ project: model.name, volumeNames: Object.freeze(volumeNames) });
}
