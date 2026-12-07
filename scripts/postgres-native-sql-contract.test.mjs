import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('native-aware empty classification preserves the exact controlled-bootstrap provenance and ACL predicate', async () => {
  const admin = await readFile(new URL('../deploy/postgres-native-support.sql', import.meta.url), 'utf8');
  const classifier = await readFile(new URL('../deploy/postgres-install-schema.sql', import.meta.url), 'utf8');
  const begin = admin.indexOf(' IF NOT EXISTS(\n') + ' IF NOT EXISTS(\n'.length;
  const end = admin.indexOf('\n ) THEN', begin); assert.ok(begin > 0 && end > begin);
  const predicate = admin.slice(begin, end).trim()
    .replaceAll('p.oid=function_oid', "p.oid=pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)')")
    .replaceAll('e.oid=extension_oid', "e.extname='milvago_lockcheck'")
    .replaceAll('administrator_oid', 'current_user::regrole')
    .replaceAll('migration_oid', "(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_database()||'_migration')");
  assert.ok(classifier.includes('SELECT 1 / CASE WHEN EXISTS(\n' + predicate + '\n) AND pg_catalog.has_function_privilege('));
  assert.ok(classifier.includes('\\set milvago_install_native_support false'));
  assert.ok(classifier.includes("AND NOT(:'milvago_install_native_support'='true' AND extname='milvago_lockcheck')"));
  assert.ok(classifier.indexOf('installation_native_package_guard') < classifier.indexOf('AS installation_schema_empty'));
});
