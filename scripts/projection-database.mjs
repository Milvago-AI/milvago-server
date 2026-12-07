import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { setTimeout as pause } from 'node:timers/promises';

// Role creation belongs to the database administrator. Drain old consumers
// before granting the new login, then let the normal migration grant models.
export async function prepareProjectionDatabase({ composeArgs, role, database, secretVariable, consumers = ['application', 'projector', 'partitions'], run = spawnSync }) {
  if (!Array.isArray(composeArgs) || composeArgs.some(value => typeof value !== 'string')
      || typeof role !== 'string' || typeof database !== 'string' || typeof secretVariable !== 'string' || typeof run !== 'function'
      || !/^[a-z_][a-z0-9_]{0,62}$/.test(role)
      || !/^[a-z_][a-z0-9_]{0,62}$/.test(database)
      || !/^[A-Z][A-Z0-9_]{0,63}$/.test(secretVariable)
      || !Array.isArray(consumers) || consumers.length < 3 || consumers.length > 10
      || !['application', 'projector', 'partitions'].every(value => consumers.includes(value))
      || new Set(consumers).size !== consumers.length
      || consumers.some(value => !['application', 'projector', 'partitions', 'maintenance', 'exports', 'migrate', 'historical-worker', 'historical-maintenance', 'identity-maintenance', 'schema-migrate'].includes(value))) {
    throw new Error('Invalid projection database preparation configuration.');
  }
  const sql = await readFile(new URL('../deploy/postgres-projector.sql', import.meta.url), 'utf8');
  if (sql.length === 0 || Buffer.byteLength(sql) > 16384) throw new Error('The projection provisioning script is missing or oversized.');
  const docker = (args, options = {}) => run('docker', ['compose', ...composeArgs, ...args], {
    encoding: 'utf8', maxBuffer: 65536, windowsHide: true, ...options,
  });
  if (docker(['stop', ...consumers], { timeout: 150000 }).status !== 0) {
    throw new Error('The old API and storage consumers could not be drained.');
  }
  if (docker(['up', '-d', 'database'], { timeout: 90000 }).status !== 0) {
    throw new Error('The preserved database could not start.');
  }
  const deadline = performance.now() + 90000;
  let ready = false;
  while (performance.now() < deadline) {
    if (docker(['exec', '-T', 'database', 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', database], { timeout: 5000 }).status === 0) {
      ready = true;
      break;
    }
    await pause(100);
  }
  if (!ready) throw new Error('The final PostgreSQL TCP server did not become ready.');
  const command = 'set -eu\nPGPASSWORD="$POSTGRES_PASSWORD" MILVAGO_PROJECTOR_PASSWORD="$' + secretVariable
    + '" exec psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate '
    + '--set=projector_role="$1" --set=database_name="$2"';
  const result = docker(['exec', '-T', 'database', 'sh', '-c', command, 'projection-provision', role, database], { input: sql, timeout: 30000 });
  if (result.status !== 0) {
    if (/\b42501\b/.test(result.stderr ?? '')) throw new Error('The existing projection login has excessive privileges or lacks its connection limit.');
    if (/\b22023\b/.test(result.stderr ?? '')) throw new Error('The projection role or deployment credential has an invalid format.');
    throw new Error('The administrator could not provision the restricted projection login.');
  }
  const loginCommand = 'set -eu\nPGPASSWORD="$' + secretVariable
    + '" PGCONNECT_TIMEOUT=5 PGOPTIONS="-c statement_timeout=5000" exec psql -X -w -h 127.0.0.1 -U "$1" -d "$2" -v ON_ERROR_STOP=1 -At -c "SELECT 1"';
  if (docker(['exec', '-T', 'database', 'sh', '-c', loginCommand, 'projection-login', role, database], { timeout: 15000 }).status !== 0) {
    throw new Error('The preserved projection login does not accept the configured deployment credential.');
  }
}
