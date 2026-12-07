package identitystorage

const bindingDefinition = `(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 version integer NOT NULL CHECK(version=1),
 instance text NOT NULL CHECK(instance ~ '^[a-f0-9]{64}$' AND instance<>repeat('0',64)),
 source_system_id text NOT NULL CHECK(source_system_id ~ '^[1-9][0-9]{0,19}$'),
 target_system_id text NOT NULL CHECK(target_system_id ~ '^[1-9][0-9]{0,19}$' AND target_system_id<>source_system_id),
 target_database_oid oid NOT NULL,
 source_present boolean NOT NULL,
 phase text NOT NULL CHECK(phase IN('prepared','ready')),
 snapshot_hash text CHECK(snapshot_hash ~ '^[a-f0-9]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((phase='prepared' AND snapshot_hash IS NULL) OR (phase='ready' AND snapshot_hash IS NOT NULL))
 )`

const schemaSQL = `
CREATE SCHEMA milvago_identity_storage;
REVOKE ALL ON SCHEMA milvago_identity_storage FROM PUBLIC;
CREATE TABLE milvago_identity_storage.binding ` + bindingDefinition + `;
REVOKE ALL ON milvago_identity_storage.binding FROM PUBLIC;
ALTER TABLE milvago_identity_storage.binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE milvago_identity_storage.binding FORCE ROW LEVEL SECURITY;
`
