import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';

const image = 'postgres:18.7-trixie@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b';
const ready = 'MILVAGO-POSTGRES-OPERATIONS/1 ready\n';
const failed = () => new Error('PostgreSQL operations preparation failed; the API remains stopped.');

// Credentials expand only inside the selected database container. Neither the
// rendered model nor child output belongs in installer logs.
const command = 'exec /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/18/bin HOME=/tmp LC_ALL=C PGCONNECT_TIMEOUT=5 PGPASSWORD="$POSTGRES_PASSWORD" timeout 25 psql -X -w -qAt -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -h 127.0.0.1 -U "${POSTGRES_USER:-postgres}" -d "$1"';

export function preparePostgresOperations({ composeArgs, run = spawnSync }) {
  const options = new Set(['-f', '--file', '--project-directory', '--env-file', '-p', '--project-name', '--profile']);
  if (!Array.isArray(composeArgs) || composeArgs.length < 2 || composeArgs.length > 32 || composeArgs.length % 2
      || typeof run !== 'function' || composeArgs.some(value => typeof value !== 'string' || !value || value.length > 4096 || /[\0\r\n]/.test(value))) throw failed();
  for (let index = 0; index < composeArgs.length; index += 2) {
    if (!options.has(composeArgs[index]) || composeArgs[index + 1].startsWith('-')) throw failed();
  }
  try {
    const asset = new URL('../deploy/postgres-operations.sql', import.meta.url);
    const stat = lstatSync(asset);
    if (!stat.isFile() || stat.size < 100 || stat.size > 32768) throw failed();
    const sql = readFileSync(asset);
    if (sql.length !== stat.size || sql.includes(0)) throw failed();
    const rendered = run('docker', ['compose', ...composeArgs, 'config', '--format', 'json'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 20000, maxBuffer: 262144,
    });
    if (!rendered || rendered.status !== 0 || rendered.error || typeof rendered.stdout !== 'string'
        || Buffer.byteLength(rendered.stdout) > 262144) throw failed();
    const model = JSON.parse(rendered.stdout);
    const database = model?.services?.database;
    if (database?.image !== image || database.entrypoint != null || database.network_mode != null
        || database.privileged === true || (database.cap_add?.length ?? 0) !== 0) throw failed();
    const raw = model?.services?.migrate?.environment?.MIGRATION_DATABASE_URL;
    if (typeof raw !== 'string' || raw.length > 4096 || /[\0\r\n]/.test(raw)) throw failed();
    const url = new URL(raw);
    if (!['postgres:', 'postgresql:'].includes(url.protocol) || url.hostname !== 'database'
        || (url.port && url.port !== '5432') || url.hash || !url.username || !url.password
        || !/^\/[a-z_][a-z0-9_]{0,62}$/.test(url.pathname)
        || (url.search !== '' && url.search !== '?pool_max_conns=1')) throw failed();
    const result = run('docker', ['compose', ...composeArgs, 'exec', '-T', '--user', '999:999', 'database',
      'sh', '-c', command, 'operations-bootstrap', url.pathname.slice(1)], {
      input: sql, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 30000, maxBuffer: 4096,
    });
    if (!result || result.status !== 0 || result.error || result.stdout !== ready) throw failed();
  } catch {
    throw failed();
  }
}
