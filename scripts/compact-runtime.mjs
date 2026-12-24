import { spawnSync } from 'node:child_process';
import { identityStoragePlacement, identityStoragePrivateInput } from './identity-storage-model.mjs';
import { runIdentityStorageJob } from './identity-storage-job.mjs';
import { preparePostgresOperations } from './postgres-operations.mjs';
import { resolve } from 'node:path';

// Require a durable choice. A transient shell setting must not switch a
// deployment into migration mode, or drop the channel on the next restart.
export function hybridDeploymentEnabled(text, environment = process.env) {
  const fields = ['MILVAGO_AGENT_CHANNEL_MODE', 'MILVAGO_HYBRID_DIRECTORY'];
  const settings = new Map();
  for (const line of text.split(/\r?\n/)) {
    const name = fields.find(field => new RegExp('^\\s*(?:export\\s+)?' + field + '\\b').test(line));
    if (!name) continue;
    if (!line.startsWith(name + '=') || settings.has(name)) throw new Error('Invalid hybrid deployment setting: ' + name);
    settings.set(name, line.slice(name.length + 1));
  }
  for (const field of fields) {
    if (environment[field] !== undefined && environment[field] !== settings.get(field)) {
      throw new Error('Hybrid deployment must match the persisted setting: ' + field);
    }
  }
  if (!settings.size) return false;
  const path = settings.get(fields[1]);
  if (!['strict','migration'].includes(settings.get(fields[0])) || !path ||
      !/^\/[A-Za-z0-9._/-]+$/.test(path) || path !== resolve(path) || path === '/') {
    throw new Error('Set a persistent channel mode and absolute private hybrid directory.');
  }
  return true;
}

function runner(composeArgs, run) {
  if (!Array.isArray(composeArgs) || composeArgs.length < 1 || composeArgs.length > 32
      || composeArgs.some(value => typeof value !== 'string' || value.length === 0 || value.length > 4096 || /[\0\r\n]/.test(value))
      || typeof run !== 'function') throw new Error('Invalid compact runtime configuration.');
  const options = new Set(['-f', '--file', '--project-directory', '--env-file', '-p', '--project-name', '--profile']);
  for (let index = 0; index < composeArgs.length; index += 2) {
    if (!options.has(composeArgs[index]) || !composeArgs[index + 1] || composeArgs[index + 1].startsWith('-')) {
      throw new Error('Invalid compact runtime configuration.');
    }
  }
  return (args, timeout, message) => {
    const result = run('docker', ['compose', ...composeArgs, ...args], { stdio: 'inherit', windowsHide: true, timeout });
    if (!result || result.status !== 0 || result.error) throw new Error(message);
  };
}

// Local source builds are explicit. Production installers authenticate an image
// independently and pass its immutable ID directly to preparation below.
export function buildLocalIdentityImage({ composeArgs, run = spawnSync }) {
  const docker = runner(composeArgs, run);
  const rendered = run('docker', ['compose', ...composeArgs, 'config', '--format', 'json'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 262144, windowsHide: true, timeout: 20000 });
  if (!rendered || rendered.status !== 0 || rendered.error) throw new Error('Identity image configuration could not be inspected.');
  identityStoragePlacement(rendered.stdout);
  const reference = JSON.parse(rendered.stdout).services['identity-storage'].image;
  docker(['build', 'identity-storage'], 1800000, 'The local identity image could not be built.');
  const image = run('docker', ['image', 'inspect', reference, '--format', '{{.Id}}'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 4096, windowsHide: true, timeout: 20000 });
  if (!image || image.status !== 0 || image.error || typeof image.stdout !== 'string'
      || !/^sha256:[a-f0-9]{64}\n?$/.test(image.stdout) || /^sha256:0+\n?$/.test(image.stdout)) throw new Error('The local identity image could not be identified.');
  return image.stdout.trim();
}

export function prepareCompactInfrastructure({ composeArgs, run = spawnSync, identityMode = 'check', identityImage, startupLock,
  runJob = runIdentityStorageJob, signal }) {
  if (!['install', 'check'].includes(identityMode)) throw new Error('Invalid identity startup mode.');
  if (identityMode === 'install') composeArgs = [...composeArgs, '--profile', 'identity-install'];
  const docker = runner(composeArgs, run);
  const result = run('docker', ['compose', ...composeArgs, 'config', '--format', 'json'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 262144, windowsHide: true, timeout: 20000 });
  if (!result || result.status !== 0 || result.error) throw new Error('Identity storage configuration could not be inspected.');
  const placement = identityStoragePlacement(result.stdout, identityMode === 'install');
  const input = identityStoragePrivateInput(result.stdout, identityMode === 'install');
  input.fill(0);
  if (typeof identityImage !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(identityImage) || /^sha256:0+$/.test(identityImage)
      || typeof startupLock !== 'string' || !startupLock || typeof runJob !== 'function') throw new Error('Identity startup requires a verified image and its startup lock.');
  docker(['stop', '--timeout', '120', ...placement.stopped], 150000,
    'Identity and application processes could not be drained before storage migration.');
  docker(['up', '-d', '--wait', '--wait-timeout', '180', ...placement.databases], 200000,
    'The application and identity databases did not become healthy.');
  return (async () => {
    const parameters = { composeArgs, rawModel: result.stdout, image: identityImage, lockDirectory: resolve(startupLock), run, signal };
    const job = async mode => {
      const result = await runJob({ ...parameters, mode });
      if (result?.completed !== true) throw new Error('Identity storage job did not confirm completion.');
    };
    if (identityMode === 'install') await job('install');
    // Always leave a successful check container for Keycloak's dependency. An
    // install receipt alone must not be substituted for this check.
    await job('check');
    docker(['up', '-d', '--no-deps', '--wait', '--wait-timeout', '180', placement.identity], 200000,
      'The independently stored identity service did not become healthy.');
  })();
}

// Run only the migrator in the foreground. --exit-code-from implies aborting
// other services in that invocation; database and identity must stay detached.
export function startCompactRuntime({ composeArgs, services = ['application', 'maintenance', 'projector', 'partitions', 'mail'], run = spawnSync }) {
  const docker = runner(composeArgs, run);
  const historical = ['historical-worker', 'historical-maintenance', 'identity-maintenance'];
  if (!Array.isArray(services) || services.length < 4 || services.length > 10
      || new Set(services).size !== services.length
      || !['application', 'maintenance', 'projector', 'partitions'].every(value => services.includes(value))
      || services.some(value => !['application', 'maintenance', 'projector', 'partitions', 'mail', 'exports', 'proxy', ...historical].includes(value))
      || (historical.some(value => services.includes(value)) && !historical.every(value => services.includes(value)))) {
    throw new Error('Invalid compact runtime service list.');
  }
  docker(['build', 'migrate'], 1800000, 'The compact runtime image could not be built.');
  // The SQL-only job installs durable identity floors before identity bootstrap.
  if (services.includes('historical-worker')) docker(
    ['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from', 'schema-migrate', 'schema-migrate'], 1860000,
    'The production schema preparation failed; the API remains stopped.');
  docker(['up', '--no-deps', '--force-recreate', '--no-build', '--exit-code-from', 'migrate', 'migrate'], 1860000,
    'The resumable migration or instance bootstrap failed; the API remains stopped.');
  preparePostgresOperations({ composeArgs, run });
  // An unrestricted `up` starts an exited migration again, even if it succeeded.
  // Its dependencies are already healthy and the migration has just completed.
  docker(['up', '-d', '--no-build', '--no-deps', ...services], 120000, 'The compact runtime could not start.');
}
