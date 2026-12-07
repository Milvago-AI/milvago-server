const invalid = () => { throw new Error('Independent identity storage and its migration gate are required before startup.'); };
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));

function dataVolume(model, service) {
  if (!record(service) || service.volumes_from?.length || service.network_mode != null
      || service.privileged || service.use_api_socket || service.devices?.length) invalid();
  if (!Array.isArray(service.volumes)
      || service.volumes.some(mount => !record(mount) || typeof mount.target !== 'string')) invalid();
  const volumes = service.volumes.filter(mount => record(mount)
    && (mount.target === '/var/lib/postgresql' || mount.target.startsWith('/var/lib/postgresql/')));
  if (volumes.length !== 1) invalid();
  const mount = volumes[0];
  if (mount.target !== '/var/lib/postgresql' || mount.type !== 'volume' || mount.read_only
      || typeof mount.source !== 'string' || !Object.hasOwn(model.volumes, mount.source)) invalid();
  const volume = model.volumes[mount.source];
  if (!record(volume) || volume.external || (volume.driver != null && volume.driver !== 'local')
      || (volume.driver_opts != null && (!record(volume.driver_opts) || Object.keys(volume.driver_opts).length))) invalid();
  if (typeof volume.name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(volume.name)) invalid();
  return { source: mount.source, name: volume.name };
}

function stateVolume(model, service, mode) {
  if (Object.keys(service).some(key => !['image', 'build', 'user', 'read_only', 'cap_drop', 'security_opt',
    'restart', 'stdin_open', 'tty', 'cpus', 'mem_limit', 'pids_limit', 'ulimits', 'tmpfs', 'volumes',
    'logging', 'environment', 'networks', 'command', 'profiles', 'entrypoint', 'labels', 'container_name', 'memswap_limit'].includes(key))) invalid();
  if (service.labels !== undefined && (!record(service.labels)
      || Object.keys(service.labels).some(key => !['ai.milvago.installation.id', 'ai.milvago.install.owner'].includes(key))
      || !/^[a-f0-9]{32}$/.test(service.labels['ai.milvago.installation.id'])
      || /^0+$/.test(service.labels['ai.milvago.installation.id'])
      || (Object.hasOwn(service.labels, 'ai.milvago.install.owner')
        && service.labels['ai.milvago.install.owner'] !== service.labels['ai.milvago.installation.id']))) invalid();
  if (service.container_name !== undefined && (typeof service.container_name !== 'string'
      || !service.labels || service.container_name !== 'mve-identity-storage-' + service.labels['ai.milvago.installation.id'] + '-' + mode)) invalid();
  if (service.memswap_limit !== undefined && ![268435456, '268435456'].includes(service.memswap_limit)) invalid();
  if (service.user !== '65532:65532' || service.read_only !== true || service.stdin_open !== true
      || (service.tty !== undefined && service.tty !== false) || service.restart !== 'no' || service.entrypoint != null
      || JSON.stringify(service.cap_drop) !== '["ALL"]'
      || JSON.stringify(service.security_opt) !== '["no-new-privileges:true"]'
      || JSON.stringify(service.command) !== JSON.stringify([mode])
      || service.cpus !== 1 || ![268435456, '268435456'].includes(service.mem_limit) || service.pids_limit !== 64
      || !record(service.logging) || service.logging.driver !== 'none'
      || Object.keys(service.logging).some(key => key !== 'driver')
      || !record(service.ulimits) || !(service.ulimits.core === 0
        || (record(service.ulimits.core) && Object.keys(service.ulimits.core).length === 0)) || service.ulimits.fsize !== 1048576
      || Object.keys(service.ulimits).length !== 2
      || JSON.stringify(service.tmpfs) !== '["/scratch:rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700"]'
      || !Array.isArray(service.volumes) || service.volumes.length !== 1) invalid();
  if (mode === 'install' ? JSON.stringify(service.profiles) !== '["identity-install"]'
    : service.profiles !== undefined) invalid();
  const mount = service.volumes[0];
  if (!record(mount) || mount.type !== 'volume' || mount.target !== '/state' || mount.read_only
      || mount.volume?.nocopy || mount.volume?.subpath || !Object.hasOwn(model.volumes, mount.source)) invalid();
  const volume = model.volumes[mount.source];
  if (!record(volume) || volume.external || (volume.driver != null && volume.driver !== 'local')
      || (volume.driver_opts != null && (!record(volume.driver_opts) || Object.keys(volume.driver_opts).length))
      || typeof volume.name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(volume.name)) invalid();
  const env = service.environment;
  if (!record(env) || Object.keys(env).sort().join(',') !== 'MILVAGO_IDENTITY_INSTANCE,MILVAGO_IDENTITY_SOURCE_HOST,MILVAGO_IDENTITY_TARGET_HOST'
      || env.MILVAGO_IDENTITY_SOURCE_HOST !== 'database' || env.MILVAGO_IDENTITY_TARGET_HOST !== 'identity-database'
      || typeof env.MILVAGO_IDENTITY_INSTANCE !== 'string' || !/^[a-f0-9]{64}$/.test(env.MILVAGO_IDENTITY_INSTANCE)
      || /^0+$/.test(env.MILVAGO_IDENTITY_INSTANCE)) invalid();
  return { source: mount.source, name: volume.name };
}

function databaseHost(value, jdbc = false) {
  if (typeof value !== 'string' || value.length > 8192) invalid();
  if (jdbc && !value.startsWith('jdbc:postgresql://')) invalid();
  let url;
  try { url = new URL(jdbc ? value.slice(5) : value); } catch { invalid(); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || url.hash || (url.port && url.port !== '5432')) invalid();
  if (jdbc && (url.username || url.password || url.search || url.pathname !== '/milvago_identity')) invalid();
  if (!jdbc) {
    // Connection keywords in a URI query can override its authority. Permit
    // pool/transport settings only, once each, before trusting the host name.
    const allowed = new Set(['pool_max_conns', 'pool_min_conns', 'pool_min_idle_conns',
      'pool_max_conn_lifetime', 'pool_max_conn_idle_time', 'pool_health_check_period',
      'connect_timeout', 'sslmode', 'application_name']);
    const seen = new Set();
    for (const [name, value] of url.searchParams) {
      if (!allowed.has(name) || seen.has(name) || !value || value.length > 256) invalid();
      seen.add(name);
    }
  }
  return url.hostname;
}

// A placement check precedes the migration job. The job must independently bind
// the physical clusters and preserve existing identity data before it can pass.
export function identityStoragePlacement(raw, requireInstall = false) {
  if (typeof requireInstall !== 'boolean' || typeof raw !== 'string' || Buffer.byteLength(raw) > 262144) invalid();
  let model;
  try { model = JSON.parse(raw); } catch { invalid(); }
  if (!record(model) || !record(model.services) || !record(model.volumes)) invalid();
  const { application, database, identity } = model.services;
  const target = model.services['identity-database'];
  const migration = model.services['identity-storage'];
  const install = model.services['identity-storage-install'];
  if (![application, identity, database, target, migration].every(record)
      || (install !== undefined && !record(install)) || (requireInstall && !record(install))
      || !record(application.environment) || !record(identity.environment)
      || identity.environment.KC_DB !== 'postgres') invalid();
  if (databaseHost(application.environment.DATABASE_URL) !== 'database'
      || databaseHost(identity.environment.KC_DB_URL, true) !== 'identity-database') invalid();
  if (typeof database.image !== 'string' || database.image !== target.image) invalid();
  const sourceVolume = dataVolume(model, database), targetVolume = dataVolume(model, target);
  if (sourceVolume.source === targetVolume.source || sourceVolume.name === targetVolume.name) invalid();
  if (!record(identity.depends_on)
      || identity.depends_on['identity-storage']?.condition !== 'service_completed_successfully') invalid();
  const state = stateVolume(model, migration, 'check');
  if ([sourceVolume, targetVolume].some(volume => volume.source === state.source || volume.name === state.name)
      || typeof migration.image !== 'string' || !migration.image) invalid();
  if (install !== undefined) {
    const installState = stateVolume(model, install, 'install');
    if (state.source !== installState.source || state.name !== installState.name || migration.image !== install.image
        || migration.environment.MILVAGO_IDENTITY_INSTANCE !== install.environment.MILVAGO_IDENTITY_INSTANCE) invalid();
  }
  for (const [name, service] of Object.entries(model.services)) {
    if (['identity-storage', 'identity-storage-install'].includes(name)) continue;
    if ((service.volumes ?? []).some(mount => mount.type === 'volume'
        && (mount.source === state.source || model.volumes[mount.source]?.name === state.name))) invalid();
  }
  const stopped = ['application', 'maintenance', 'exports', 'projector', 'partitions',
    'historical-worker', 'historical-maintenance', 'identity-maintenance', 'schema-migrate', 'migrate', 'proxy', 'identity'].filter(name => Object.hasOwn(model.services, name));
  return Object.freeze({ stopped: Object.freeze(stopped), databases: Object.freeze(['database', 'identity-database']),
    gate: 'identity-storage', identity: 'identity' });
}

// The caller must keep this frame on a private pipe. No credential is part of
// the public placement result, process arguments, diagnostic or job environment.
export function identityStoragePrivateInput(raw, requireInstall = false) {
  identityStoragePlacement(raw, requireInstall);
  const model = JSON.parse(raw), source = model.services.database.environment;
  const target = model.services['identity-database'].environment, identity = model.services.identity.environment;
  const secret = value => typeof value === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(value);
  if (!record(source) || !record(target) || source.MILVAGO_IDENTITY_STORAGE !== 'separate'
      || !secret(source.POSTGRES_PASSWORD) || !secret(target.POSTGRES_PASSWORD)
      || source.POSTGRES_PASSWORD === target.POSTGRES_PASSWORD
      || !secret(target.IDENTITY_DB_PASSWORD) || target.IDENTITY_DB_PASSWORD !== identity.KC_DB_PASSWORD
      || [source.POSTGRES_PASSWORD, target.POSTGRES_PASSWORD].includes(target.IDENTITY_DB_PASSWORD)
      || identity.KC_DB_USERNAME !== 'milvago_identity'
      || [source, target].some(env => env.POSTGRES_USER !== undefined && env.POSTGRES_USER !== 'postgres')) invalid();
  const coordinate = (host, database, password) => {
    const url = new URL(`postgresql://postgres@${host}:5432/${database}`);
    url.password = password;
    return url.href;
  };
  return Buffer.from(JSON.stringify({ version: 1,
    instance: model.services['identity-storage'].environment.MILVAGO_IDENTITY_INSTANCE,
    source_url: coordinate('database', 'postgres', source.POSTGRES_PASSWORD),
    target_url: coordinate('identity-database', 'milvago_identity', target.POSTGRES_PASSWORD),
  }) + '\n');
}
