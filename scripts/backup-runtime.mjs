import { spawnSync } from 'node:child_process';
import { backupComposeArguments, prepareBackupAuthentication } from './backup-authentication.mjs';
import { backupDeploymentEnvironment, prepareBackupClientEnvelope, validateBackupComposeModel } from './backup-deployment.mjs';

const invalid = () => { throw new Error('Invalid compact backup runtime configuration.'); };
const unavailable = () => { throw new Error('Compact backup runtime preparation is unavailable.'); };

// Regular compact installation/upgrade only. Image authentication, serialization
// of installer/configuration writers and fencing external writers belong to the
// caller. This never starts the API or authorizes a restored instance to serve.
export async function prepareCompactBackupRuntime(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype
      || ['composeArgs', 'deployment'].some(key => !Object.hasOwn(input, key))
      || Object.keys(input).some(key => !['composeArgs', 'deployment', 'clientMaterial', 'reuseClientMaterial', 'startScheduler', 'run'].includes(key))
      || Object.hasOwn(input, 'clientMaterial') === Object.hasOwn(input, 'reuseClientMaterial')
      || (Object.hasOwn(input, 'reuseClientMaterial') && input.reuseClientMaterial !== true)
      || (Object.hasOwn(input, 'startScheduler') && typeof input.startScheduler !== 'boolean')) invalid();
  const run = Object.hasOwn(input, 'run') ? input.run : spawnSync;
  const startScheduler = input.startScheduler !== false;
  if (typeof run !== 'function') invalid();
  let composeArgs, environment, material;
  try {
    composeArgs = backupComposeArguments([...backupComposeArguments(input.composeArgs),
      '--profile', 'backup', '--profile', 'backup-prepare', '--profile', 'backup-observe']);
    environment = backupDeploymentEnvironment(input.deployment);
    if (Object.hasOwn(input, 'clientMaterial')) material = prepareBackupClientEnvelope(input.clientMaterial);
  } catch { invalid(); }
  const invoke = (binary, args, options = {}) => run(binary, args,
    { ...options, env: { ...process.env, ...environment } });
  const compose = (args, options = {}) => {
    let result;
    try {
      result = invoke('docker', ['compose', ...composeArgs, ...args],
        { encoding: 'utf8', windowsHide: true, timeout: 35000, maxBuffer: 262144, ...options });
    } catch { unavailable(); }
    if (!result || result.error || result.status !== 0 || typeof result.stdout !== 'string' || typeof result.stderr !== 'string'
        || Buffer.byteLength(result.stdout + result.stderr) > 262144) unavailable();
    return result.stdout;
  };
  // Config can contain other services' private variables. Parse in memory and
  // never return it, print it, or include a child diagnostic in an exception.
  const rendered = compose(['config', '--format', 'json'], { timeout: 20000 });
  let model;
  try { model = JSON.parse(rendered); validateBackupComposeModel(model, environment); } catch { invalid(); }
  const job = (service, command = [], options = {}) => compose(
    ['run', '--rm', '-T', '--no-deps', '--pull', 'never', service, ...command], options);
  const digest = job('backup-runtime-install', ['binary-digest']);
  if (digest !== environment.MILVAGO_BACKUP_RUNTIME_ID + '\n') unavailable();
  // Restarts reuse the independently checked private volume. Never send an
  // empty replacement envelope or recreate keys when no material is supplied.
  if (material && job('backup-client-bootstrap', [], { input: material }) !== '') unavailable();
  if (job('backup-runtime-install') !== '' || job('backup-credentials-check') !== '' || job('backup-spool-prepare') !== '') unavailable();

  // Stop every managed writer before replacing PostgreSQL's container. A
  // successful preparation intentionally leaves these services stopped.
  const consumers = ['application', 'identity', 'maintenance', 'projector', 'partitions', 'migrate', 'schema-migrate',
    'historical-worker', 'historical-maintenance', 'identity-maintenance', 'exports', 'backup-scheduler', 'backup-initial-check', 'backup-initial-cycle'].filter(name => Object.hasOwn(model.services, name));
  if (consumers.length) compose(['stop', '--timeout', '120', ...consumers], { timeout: 150000 });
  compose(['up', '-d', '--no-deps', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '180', 'database'], { timeout: 200000 });
  try { await prepareBackupAuthentication({ composeArgs, run: invoke }); } catch { unavailable(); }
  job('backup-stanza', [], { timeout: 300000 });
  job('backup-stanza', ['--config=/run/pgbackrest/pgbackrest.conf', '--stanza=milvago', 'check'], { timeout: 300000 });
  if (startScheduler) compose(['up', '-d', '--no-deps', '--no-build', 'backup-scheduler']);
  // A running scheduler/checkpoint is not a backup-health or recovery proof.
  // The installer must establish readiness separately before starting traffic.
  return Object.freeze({ environment, configurationPrepared: true, schedulerStarted: startScheduler,
    initialBackupPending: true, applicationStarted: false });
}

// Initial provisioning only: native file verification can take hours. This is
// neither a periodic health probe nor authority to serve a restored database.
// Caller serializes installers/config writers and keeps application traffic off.
export async function checkInitialBackupReadiness(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype
      || ['composeArgs', 'deployment'].some(key => !Object.hasOwn(input, key))
      || Object.keys(input).some(key => !['composeArgs', 'deployment', 'run'].includes(key))) invalid();
  const run = Object.hasOwn(input, 'run') ? input.run : spawnSync;
  if (typeof run !== 'function') invalid();
  let composeArgs, environment;
  try {
    composeArgs = backupComposeArguments([...backupComposeArguments(input.composeArgs),
      '--profile', 'backup', '--profile', 'backup-prepare', '--profile', 'backup-observe']);
    environment = backupDeploymentEnvironment(input.deployment);
  } catch { invalid(); }
  const compose = (args, options = {}) => {
    let result;
    try {
      result = run('docker', ['compose', ...composeArgs, ...args], { encoding: 'utf8', windowsHide: true,
        timeout: 35000, maxBuffer: 262144, env: { ...process.env, ...environment }, ...options });
    } catch { unavailable(); }
    if (!result || result.error || result.status !== 0 || typeof result.stdout !== 'string' || typeof result.stderr !== 'string'
        || Buffer.byteLength(result.stdout + result.stderr) > 262144) unavailable();
    return result.stdout;
  };
  const rendered = compose(['config', '--format', 'json'], { timeout: 20000 });
  try { validateBackupComposeModel(JSON.parse(rendered), environment); } catch { invalid(); }
  const digest = compose(['run', '--rm', '-T', '--no-deps', '--pull', 'never', 'backup-runtime-install', 'binary-digest']);
  if (digest !== environment.MILVAGO_BACKUP_RUNTIME_ID + '\n') unavailable();
  try {
    compose(['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from',
      'backup-initial-check', 'backup-initial-check'], { timeout: 12 * 3600000 + 60000 });
  } finally {
    // Killing the host Docker client alone does not stop its container. Signal
    // the owned service as well; Go cancels its native worker process group.
    compose(['stop', '--timeout', '15', 'backup-initial-check']);
  }
  return Object.freeze({ initialBackupsVerified: true, applicationStarted: false, restoreAuthorized: false });
}
