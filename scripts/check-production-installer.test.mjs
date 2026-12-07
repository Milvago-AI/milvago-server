import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Exercise the same copied module tree as the full CI recipe, without Docker.
// Its own assertions compare the generated realm and environment across retries.
for (const extra of [[], ['--localhost']]) {
  test('installer CI initializer preserves its complete imports and private configuration: ' + (extra.length ? 'localhost' : 'https'), () => {
    const result = spawnSync(process.execPath, ['scripts/check-production-installer.mjs', '--configuration-unit', ...extra], {
      cwd: fileURLToPath(new URL('..', import.meta.url)), encoding: 'utf8', timeout: 10000, maxBuffer: 32768,
      env: { PATH: '/unavailable', HOME: process.env.HOME, TMPDIR: process.env.TMPDIR },
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.equal(result.stdout, 'Initializer imports and private configuration preservation passed.\n');
  });
}

for(const extra of [[],['--localhost']]){
 test('public identity override preserves operator configuration: '+(extra.length?'localhost':'https'),()=>{
  const result=spawnSync(process.execPath,['scripts/check-production-installer.mjs','--override-unit',...extra],{
   cwd:fileURLToPath(new URL('..',import.meta.url)),encoding:'utf8',timeout:10000,maxBuffer:32768,
   env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:process.env.HOME,TMPDIR:process.env.TMPDIR},
  });
  assert.equal(result.error,undefined);assert.equal(result.status,0,result.stderr);assert.equal(result.stderr,'');
  assert.equal(result.stdout,'Public identity override renders without changing operator configuration.\n');
 });
}
