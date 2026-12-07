import { backupDeploymentEnvironment } from './backup-deployment.mjs';
import { renderPgBackRestTLSConfiguration } from './pgbackrest-policy.mjs';

export const environment = () => ({ image: 'sha256:' + 'a'.repeat(64), nativeDigest: 'b'.repeat(64), generation: 'c'.repeat(32) });
export function fixture() {
  const specification = { stanza: 'milvago', database: { path: '/var/lib/postgresql/18/docker',
    socket: '/var/run/postgresql', port: 5432, user: 'milvago_backup', database: 'milvago' },
  repositories: [1, 2].map(n => ({ host: `repo${n}.invalid`, port: 8432, path: '/var/lib/pgbackrest/milvago',
    hostConfigFile: '/run/pgbackrest/pgbackrest.conf', caFile: `/run/pgbackrest/repo${n}-ca.pem`,
    clientCertFile: `/run/pgbackrest/repo${n}-client.pem`, clientKeyFile: `/run/pgbackrest/repo${n}-client.key`,
    cipherKey: 'fixture_' + n + '_' + 'x'.repeat(40) })) };
  return { files: { 'pgbackrest.conf': renderPgBackRestTLSConfiguration(specification),
    ...Object.fromEntries([1, 2].flatMap(n => ['ca.pem', 'client.pem', 'client.key'].map(suffix =>
      [`repo${n}-${suffix}`, 'synthetic-public-parser-fixture-only']))) } };
}

export function composeFixture() {
  const metadata = backupDeploymentEnvironment(environment());
  const mount = (source, target, readOnly) => ({ type: 'volume', source, target, read_only: readOnly,
    ...(readOnly ? { volume: { nocopy: true } } : {}) });
  const shared = [mount('database', '/var/lib/postgresql', true), mount('backup-pg-socket', '/var/run/postgresql', true),
    mount('backup-client-material', '/run/pgbackrest', true)];
  const model = { name: 'fixture-backup', services: {}, networks: { 'backup-egress': { driver: 'bridge' } }, volumes: {
    'backup-runtime-public': { name: 'fixture-backup_backup_runtime_' + environment().nativeDigest },
    'backup-client-material': { name: 'fixture-backup_backup_client_' + environment().generation },
    'backup-schedule': { name: 'fixture-backup_backup_schedule_' + environment().generation },
    'backup-archive-spool': { name: 'fixture-backup_backup_spool_' + environment().generation },
  } };
  for (const [name, command, volumes] of [
    ['backup-client-bootstrap', ['materialize-client-volume'], [mount('backup-client-material', '/var/lib/milvago/pgbackrest/client', false)]],
    ['backup-runtime-install', ['install-runtime'], [mount('backup-runtime-public', '/var/lib/milvago/pgbackrest/runtime', false)]],
    ['backup-credentials-check', ['check-client'], [mount('backup-client-material', '/run/pgbackrest', true)]],
    ['backup-spool-prepare', ['prepare-archive-spool'], [mount('backup-archive-spool', '/var/lib/milvago/pgbackrest/spool', false)]],
    ['backup-initial-check', ['check-initial-backups'], structuredClone(shared)],
    ['backup-initial-cycle', ['backup-cycle'], [...structuredClone(shared), mount('backup-schedule', '/var/lib/milvago/pgbackrest/schedule', false)]],
    ['backup-stanza', ['--config=/run/pgbackrest/pgbackrest.conf', '--stanza=milvago', 'stanza-create'], structuredClone(shared)],
    ['backup-scheduler', ['schedule-backups'], [...structuredClone(shared), mount('backup-schedule', '/var/lib/milvago/pgbackrest/schedule', false)]],
    ['backup-metrics', ['backup-metrics'], [mount('backup-schedule', '/var/lib/milvago/pgbackrest/schedule', true)]],
  ]) model.services[name] = { image: metadata.MILVAGO_BACKUP_IMAGE, user: '999:999', read_only: true,
    command, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], environment: {}, volumes,
    tmpfs: ['/tmp:rw,nosuid,nodev,noexec,size=128m'],
    restart: name === 'backup-scheduler' ? 'unless-stopped' : 'no',
    logging: name==='backup-scheduler'?{driver:'local',options:{'max-size':'4m','max-file':'1',compress:'false'}}:{driver:'none'},
    ...(['backup-stanza', 'backup-scheduler', 'backup-initial-check', 'backup-initial-cycle'].includes(name) ? { networks: { 'backup-egress': {} } } : { network_mode: 'none' }),
    ...(name === 'backup-stanza' ? { entrypoint: ['/usr/local/bin/pgbackrest'] } : {}) };
  model.services.database = { image: 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b',
  volumes: [mount('database', '/var/lib/postgresql', false), mount('backup-pg-socket', '/var/run/postgresql', false),
    mount('backup-client-material', '/run/pgbackrest', true), mount('backup-runtime-public', '/opt/pgbackrest', true),
    { ...mount('backup-archive-spool', '/var/spool/pgbackrest', false), volume: { nocopy: true } }],
  command: ['postgres', '-c', 'max_connections=160', '-c', 'max_locks_per_transaction=1024', '-c', 'multixact_member_buffers=16MB', '-c', 'multixact_offset_buffers=4MB', '-c', 'shared_buffers=1GB', '-c', 'work_mem=16MB', '-c', 'temp_file_limit=256MB', '-c', 'max_wal_size=1GB', '-c', 'wal_compression=lz4', '-c', 'shared_preload_libraries=pg_stat_statements', '-c', 'pg_stat_statements.max=10000', '-c', 'pg_stat_statements.track=all', '-c', 'pg_stat_statements.track_utility=off', '-c', 'pg_stat_statements.track_planning=off', '-c', 'track_io_timing=on', '-c', 'track_wal_io_timing=on', '-c', 'fsync=on', '-c', 'full_page_writes=on', '-c', 'synchronous_commit=on', '-c', 'archive_mode=on',
    '-c', 'archive_timeout=60s', '-c', 'archive_command=env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp LC_ALL=C /opt/pgbackrest/pgbackrest --config=/run/pgbackrest/pgbackrest.conf --stanza=milvago archive-push "%p"'] };
  return { model, metadata };
}

