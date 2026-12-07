import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { setTimeout as pause } from 'node:timers/promises';

const assets = Object.freeze(['postgres-backup-auth-prepare.sh', 'postgres-backup-auth-preflight.sql',
  'postgres-backup-auth-check.sql', 'postgres-backup-hba.conf', 'postgres-backup-ident.conf', 'postgres-backup-role.sql']);
const invalid = () => { throw new Error('Invalid backup authentication deployment.'); };
const unavailable = () => { throw new Error('Backup authentication preparation is unavailable.'); };
const path = '/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/18/bin';

function validateArguments(args) {
  if (!Array.isArray(args) || args.length < 2 || args.length > 32 || args.length % 2) invalid();
  const single = new Set();
  let files = 0;
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index], value = args[index + 1];
    if (typeof value !== 'string' || !value || value.length > 4096 || /[\u0000-\u001f\u007f]/.test(value) || value.startsWith('-')) invalid();
    if (flag === '-f' || flag === '--file') {
      if (value.includes('://')) invalid();
      files++;
    } else if (flag === '-p' || flag === '--project-name') {
      if (single.has('project') || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(value)) invalid();
      single.add('project');
    } else if (flag === '--project-directory') {
      if (single.has(flag) || value.includes('://')) invalid();
      single.add(flag);
    } else if (flag === '--profile') {
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(value)) invalid();
    } else if (flag === '--env-file') {
      if (value.includes('://')) invalid();
    } else invalid();
  }
  if (!files) invalid();
}

export function backupComposeArguments(args) {
  validateArguments(args);
  return Object.freeze([...args]);
}

async function readAsset(name) {
  let handle;
  try {
    handle = await open(new URL('../deploy/' + name, import.meta.url), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > 65536n) unavailable();
    const buffer = Buffer.alloc(65537);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    const bytes = buffer.subarray(0, length);
    const after = await handle.stat({ bigint: true });
    if (BigInt(length) !== before.size || before.size !== after.size || before.mtimeNs !== after.mtimeNs
        || after.nlink !== 1n || bytes.includes(0)) unavailable();
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch { unavailable(); }
  finally { try { await handle?.close(); } catch { unavailable(); } }
}

// Only public pinned-source assets cross stdin. No database or backup secret is
// put in a command argument, Compose environment, generated file on the host, or log.
export async function backupAuthenticationScript() {
  let script = `set -eu\numask 077\nPATH=${path}\nexport PATH LC_ALL=C\n`;
  script += 'test "$(id -u)" = 999\nstage=$(mktemp -d /tmp/milvago-backup-auth.XXXXXXXX)\n';
  script += 'cleanup() {\n  case "$stage" in /tmp/milvago-backup-auth.*) ;; *) return ;; esac\n';
  script += '  test "$(readlink -f "$stage")" = "$stage" || return\n';
  script += '  rm -f -- ' + assets.map(name => `"$stage/${name}"`).join(' ') + '\n  rmdir -- "$stage"\n}\n';
  script += "trap cleanup EXIT\ntrap 'exit 1' HUP INT TERM\n";
  for (const [index, name] of assets.entries()) {
    const content = await readAsset(name);
    const delimiter = 'MILVAGO_BACKUP_PUBLIC_ASSET_' + index;
    if (content.split('\n').includes(delimiter)) unavailable();
    script += `cat > "$stage/${name}" <<'${delimiter}'\n${content}${content.endsWith('\n') ? '' : '\n'}${delimiter}\n`;
  }
  script += 'sh "$stage/postgres-backup-auth-prepare.sh" "$stage"\n';
  script += 'PGCONNECT_TIMEOUT=5 PGOPTIONS="-c statement_timeout=5000 -c lock_timeout=500" ';
  script += 'psql -X -w -qAt -h /var/run/postgresql -U postgres -d milvago -v ON_ERROR_STOP=1 ';
  script += '-f "$stage/postgres-backup-role.sql" >/dev/null 2>&1\n';
  if (Buffer.byteLength(script) > 131072) unavailable();
  return script;
}

// Caller fences consumers first. This provisions authentication only; it never
// starts services or supplies the independent authority needed after a restore.
export async function prepareBackupAuthentication(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype
      || !Object.hasOwn(input, 'composeArgs') || Object.keys(input).some(key => !['composeArgs', 'run'].includes(key))) invalid();
  const suppliedArguments = input.composeArgs;
  const run = Object.hasOwn(input, 'run') ? input.run : spawnSync;
  if (typeof run !== 'function') invalid();
  const composeArgs = backupComposeArguments(suppliedArguments);
  const exec = (user, command, options = {}) => {
    let result;
    try {
      result = run('docker', ['compose', ...composeArgs, 'exec', '-T', '--user', user, 'database',
        '/usr/bin/env', '-i', 'PATH=' + path, 'HOME=/tmp', 'LC_ALL=C', 'PGCONNECT_TIMEOUT=3',
        ...command], { encoding: 'utf8', windowsHide: true, timeout: 8000, maxBuffer: 65536, ...options });
    } catch { unavailable(); }
    if (!result || result.error || !Number.isInteger(result.status) || typeof result.stdout !== 'string'
        || typeof result.stderr !== 'string' || Buffer.byteLength(result.stdout + result.stderr) > 65536) unavailable();
    return result;
  };
  const prepared = exec('999:999', ['timeout', '75', 'sh', '-s'], { input: await backupAuthenticationScript(), timeout: 80000 });
  if (prepared.status !== 0 || prepared.stdout !== '') unavailable();
  const probe = (user, host, database, timeout = 8000) => exec(user,
    ['psql', '-X', '-w', '-qAt', '-h', host, '-U', 'milvago_backup', '-d', database, '-c', 'SELECT 1'], { timeout });
  const deadline = performance.now() + 5000;
  let accepted = false;
  while (performance.now() < deadline) {
    const good = probe('999:999', '/var/run/postgresql', 'milvago', Math.max(1, Math.min(4000, Math.ceil(deadline - performance.now()))));
    if (good.status === 0 && good.stdout.trim() === '1') { accepted = true; break; }
    await pause(100);
  }
  if (!accepted) unavailable();
  for (const [user, host, database] of [['33:33', '/var/run/postgresql', 'milvago'],
    ['999:999', '/var/run/postgresql', 'postgres'], ['999:999', '127.0.0.1', 'milvago']]) {
    const refused = probe(user, host, database);
    // psql status 2 is a connection failure. Status 1 is a SQL error after
    // connection, which must never be mistaken for a refused login.
    if (refused.status !== 2 || refused.stdout !== '' || !refused.stderr.trim()) unavailable();
  }
  return Object.freeze({ authenticationPrepared: true, allowedLoginVerified: true, otherLoginsRefused: true });
}
