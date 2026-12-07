// Native pgBackRest TLS repositories. Credentials stay outside PGDATA/backups.
const invalid = () => { throw new Error('Invalid pgBackRest configuration.'); };

function object(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype
      || Object.keys(value).length !== keys.length
      || keys.some(key => !Object.hasOwn(value, key))) invalid();
}

function text(value, pattern, max) {
  if (typeof value !== 'string' || value.length > max || /[\u0000-\u0020\u007f]/.test(value) || !pattern.test(value)) invalid();
  return value;
}

function name(value) { return text(value, /^[a-z][a-z0-9_]{0,62}$/, 63); }
function path(value) {
  text(value, /^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/, 512);
  if (value.split('/').some(part => part === '.' || part === '..')) invalid();
  return value;
}
function host(value) {
  text(value, /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/, 253);
  if (value.split('.').some(part => !part || part.length > 63 || part.startsWith('-') || part.endsWith('-'))) invalid();
  return value;
}
function port(value) {
  if (!Number.isInteger(value) || value < 1024 || value > 65535) invalid();
  return value;
}

export const pgBackRestScheduleUTC = Object.freeze([
  Object.freeze({ type: 'full', cron: '0 0 * * 0' }),
  Object.freeze({ type: 'diff', cron: '0 0 * * 1-6' }),
  Object.freeze({ type: 'incr', cron: '0 6,12,18 * * *' }),
]);

// The caller must write returned configuration as private files, never log it.
// Distinct host names/keys cannot prove distinct physical failure domains.
export function renderPgBackRestTLSConfiguration(input) {
  object(input, ['stanza', 'database', 'repositories']);
  const stanza = name(input.stanza);
  object(input.database, ['path', 'socket', 'port', 'user', 'database']);
  const db = input.database;
  const database = [
    `[${stanza}]`, `pg1-path=${path(db.path)}`, `pg1-socket-path=${path(db.socket)}`,
    `pg1-port=${port(db.port)}`, `pg1-user=${name(db.user)}`, `pg1-database=${name(db.database)}`,
  ];
  if (!Array.isArray(input.repositories) || input.repositories.length !== 2) invalid();
  const repositories = input.repositories.map(repo => {
    object(repo, ['host', 'port', 'path', 'hostConfigFile', 'caFile', 'clientCertFile', 'clientKeyFile', 'cipherKey']);
    return {
      host: host(repo.host), port: port(repo.port), path: path(repo.path),
      hostConfigFile: path(repo.hostConfigFile),
      caFile: path(repo.caFile), clientCertFile: path(repo.clientCertFile), clientKeyFile: path(repo.clientKeyFile),
      cipherKey: text(repo.cipherKey, /^[A-Za-z0-9_-]{43,128}$/, 128),
    };
  });
  if (repositories[0].host === repositories[1].host
      || repositories[0].cipherKey === repositories[1].cipherKey
      || repositories[0].clientKeyFile === repositories[1].clientKeyFile) invalid();
  // No archive-push queue cap: overflowing it can acknowledge and discard WAL.
  // Retention is a time window, including WAL from the oldest retained full.
  const lines = [
    '[global]', 'archive-async=y', 'archive-check=y', 'archive-timeout=120',
    'spool-path=/var/spool/pgbackrest', 'archive-get-queue-max=32MiB', 'io-timeout=10',
    'checksum-page=y', 'checksum-page-error=y', 'compress-type=zst', 'db-timeout=180', 'protocol-timeout=240',
    'process-max=2', 'start-fast=y', 'log-level-console=warn', 'log-level-file=off',
    'lock-path=/tmp/pgbackrest-lock',
  ];
  for (const [index, repo] of repositories.entries()) {
    const prefix = `repo${index + 1}`;
    lines.push(
      `${prefix}-type=posix`, `${prefix}-path=${repo.path}`,
      `${prefix}-host=${repo.host}`, `${prefix}-host-port=${repo.port}`, `${prefix}-host-type=tls`,
      `${prefix}-host-config=${repo.hostConfigFile}`,
      `${prefix}-host-ca-file=${repo.caFile}`, `${prefix}-host-cert-file=${repo.clientCertFile}`,
      `${prefix}-host-key-file=${repo.clientKeyFile}`,
      `${prefix}-cipher-type=aes-256-cbc`, `${prefix}-cipher-pass=${repo.cipherKey}`,
      `${prefix}-retention-full-type=time`, `${prefix}-retention-full=35`,
    );
  }
  return `${lines.join('\n')}\n\n${database.join('\n')}\n`;
}
