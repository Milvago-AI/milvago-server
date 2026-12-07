import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { installationSchemaCeiling, parseInstallationDatabaseSchema as parse } from './install-schema.mjs';

test('schema classifier preserves the empty/recognized distinction without readiness claims', () => {
  assert.deepEqual(parse(Buffer.from('MILVAGO-DATABASE-SCHEMA/1 empty\n')), { state: 'empty' });
  for (const version of [2,2026110202,installationSchemaCeiling]) {
    const result=parse(Buffer.from('MILVAGO-DATABASE-SCHEMA/1 recognized '+version+'\n'));
    assert.deepEqual(result,{ state:'recognized',version });assert.ok(Object.isFrozen(result));
    assert.equal(Object.hasOwn(result,'ready'),false);assert.equal(Object.hasOwn(result,'fresh'),false);
  }
});

test('schema classifier rejects malformed, future, oversized and aliased frames', () => {
  const p='MILVAGO-DATABASE-SCHEMA/1 ';
  for(const value of [Buffer.alloc(0),p+'empty\n',undefined,null,{},new Uint8Array([1]),
    Buffer.from(p+'empty'),Buffer.from(p+'empty\r\n'),Buffer.from(p+'empty\n\n'),Buffer.from('\ufeff'+p+'empty\n'),
    Buffer.concat([Buffer.from(p+'recognized '),Buffer.from([0xff]),Buffer.from('\n')]),Buffer.alloc(97),
    ...['fresh','current','empty ','recognized 0','recognized 1','recognized 02','recognized +2','recognized 2.0',
      'recognized 2e9','recognized 2147483647','recognized '+(installationSchemaCeiling+1),'recognized 99999999999',
      'recognized 2\nsecret','recognized 2\0','recognized 2\t','recognized 2\n'].map(x=>Buffer.from(p+x+'\n'))]) {
    assert.throws(()=>parse(value),/^Error: Database schema classification is unavailable;/);
  }
});

test('schema classifier ceiling matches the real Go runtime and fixed SQL', async () => {
  const runtime=await readFile(new URL('../server/internal/app/runtime.go',import.meta.url),'utf8');
  const sql=await readFile(new URL('../deploy/postgres-install-schema.sql',import.meta.url),'utf8');
  assert.equal(Number(runtime.match(/runtimeSchemaVersion\s*=\s*([0-9]+)/)?.[1]),installationSchemaCeiling);
  assert.equal(Number(sql.match(/max\(version\)<=([0-9]+)/)?.[1]),installationSchemaCeiling);
  assert.ok(!sql.includes('CREATE '));assert.ok(!sql.includes('UPDATE '));
  assert.ok(sql.includes('READ COMMITTED READ ONLY'));assert.ok(sql.includes('LOCK TABLE ONLY'));
});

test('schema CLI bounds stdin and emits one public receipt only after complete parsing', () => {
  const file=fileURLToPath(new URL('./install-schema.mjs',import.meta.url));
  for(const [input,args,accepted] of [
    ['MILVAGO-DATABASE-SCHEMA/1 empty\n',[],true],
    ['MILVAGO-DATABASE-SCHEMA/1 recognized 2026110546\n',[],true],
    ['MILVAGO-DATABASE-SCHEMA/1 empty\n\n',[],false],
    ['MILVAGO-DATABASE-SCHEMA/1 empty\n',['image/png'],false],
    [Buffer.alloc(97),[],false],[Buffer.from([0xff]),[],false],['',[],false],
  ]) {
    const result=spawnSync(process.execPath,[file,...args],{input,encoding:'utf8',timeout:5000,maxBuffer:1024,
      env:{PATH:process.env.PATH,HOME:process.env.HOME,TMPDIR:process.env.TMPDIR}});
    assert.equal(result.error,undefined);assert.equal(result.status,accepted?0:1);
    if(accepted) { assert.equal(result.stderr,'');assert.deepEqual(JSON.parse(result.stdout),parse(Buffer.from(input))); }
    else { assert.equal(result.stdout,'');assert.equal(result.stderr,'Database schema classification is unavailable.\n'); }
  }
});
