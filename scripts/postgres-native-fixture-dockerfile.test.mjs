import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const recipe = await readFile(new URL('../deploy/pgbackrest/Dockerfile', import.meta.url), 'utf8');
async function generate(t, bytes) {
  const root = await mkdtemp(join(tmpdir(), 'native-fixture-recipe-')); await chmod(root, 0o700);
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'scripts')); await mkdir(join(root, 'deploy/pgbackrest'), { recursive: true });
  await copyFile(new URL('./postgres-native-fixture-dockerfile.sh', import.meta.url), join(root, 'scripts/generate.sh'));
  await writeFile(join(root, 'deploy/pgbackrest/Dockerfile'), bytes);
  return spawnSync('/bin/sh', [join(root, 'scripts/generate.sh')], { encoding: 'utf8', timeout: 5000, maxBuffer: 16384,
    env: { PATH: '/usr/bin:/bin', HOME: root, TMPDIR: root } });
}
test('the CI fixture compiles exact production native stages and exports only the public bundle', async t => {
  const result = await generate(t, recipe);
  const start = recipe.indexOf('FROM postgres:', recipe.indexOf('FROM postgres:') + 1);
  const end = recipe.indexOf('FROM golang:', recipe.indexOf(' AS postgres-support'));
  assert.equal(result.status, 0, result.stderr); assert.equal(result.stderr, '');
  assert.equal(result.stdout, recipe.slice(start, end) + '\nFROM scratch AS postgres-fixture\nCOPY --from=postgres-support /tmp/postgres-bundle/ /extension/\n');
  assert.ok(!result.stdout.includes('AS helper') && !result.stdout.includes('pgbackrest.tar.gz'));
});
for (const stage of ['postgres-headers', 'postgres-support', 'helper']) test(`a missing ${stage} stage cannot produce an admitted recipe`, async t => {
  const result = await generate(t, recipe.replace(' AS ' + stage, ' AS unexpected-stage'));
  assert.notEqual(result.status, 0); assert.ok(!result.stdout.includes('AS postgres-fixture'));
});
