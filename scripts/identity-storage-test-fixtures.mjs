export function independentIdentityModel() {
  const image = 'postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e';
  const job = mode => ({ image: 'milvago-identity-fixture:build', user: '65532:65532', read_only: true,
    restart: 'no', stdin_open: true, tty: false, cpus: 1, mem_limit: 268435456, pids_limit: 64,
    cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], logging: { driver: 'none' },
    ulimits: { core: 0, fsize: 1048576 },
    tmpfs: ['/scratch:rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700'],
    volumes: [{ type: 'volume', source: 'identity-state', target: '/state' }], command: [mode],
    ...(mode === 'install' ? { profiles: ['identity-install'] } : {}),
    environment: { MILVAGO_IDENTITY_SOURCE_HOST: 'database', MILVAGO_IDENTITY_TARGET_HOST: 'identity-database',
      MILVAGO_IDENTITY_INSTANCE: 'a'.repeat(64) },
  });
  return {
    name: 'milvago-identity-fixture',
    services: {
      application: { environment: { DATABASE_URL: 'postgresql://fixture_runtime:fixture_value@database:5432/milvago' } },
      database: { image, environment: { POSTGRES_PASSWORD: 'b'.repeat(64), MILVAGO_IDENTITY_STORAGE: 'separate' },
        volumes: [{ type: 'volume', source: 'database', target: '/var/lib/postgresql' }] },
      'identity-database': { image, environment: { POSTGRES_PASSWORD: 'c'.repeat(64), IDENTITY_DB_PASSWORD: 'd'.repeat(64) },
        volumes: [{ type: 'volume', source: 'identity-database', target: '/var/lib/postgresql' }] },
      'identity-storage': job('check'), 'identity-storage-install': job('install'),
      identity: { environment: { KC_DB: 'postgres', KC_DB_URL: 'jdbc:postgresql://identity-database:5432/milvago_identity',
        KC_DB_USERNAME: 'milvago_identity', KC_DB_PASSWORD: 'd'.repeat(64) },
        depends_on: { 'identity-storage': { condition: 'service_completed_successfully' } } },
    },
    volumes: { database: { name: 'milvago-identity-fixture_database' },
      'identity-database': { name: 'milvago-identity-fixture_identity-database' },
      'identity-state': { name: 'milvago-identity-fixture_identity-state' } },
  };
}
