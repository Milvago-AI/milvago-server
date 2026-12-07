import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const installer = readFileSync(new URL('../install-private.sh', import.meta.url), 'utf8');
const functionSource = installer.match(/^prepare_postgres_operations\(\) \{\n[\s\S]*?^\}\n/m)?.[0];
const sql = readFileSync(new URL('../deploy/postgres-operations.sql', import.meta.url));

test('private installation provisions operations after migration and before any application startup', () => {
  assert.ok(functionSource);
  const migration = installer.indexOf('run_docker "${compose[@]}" up --no-deps --force-recreate --no-build --exit-code-from migrate migrate');
  const operations = installer.indexOf("prepare_postgres_operations || fail '");
  const startup = installer.indexOf('run_docker "${compose[@]}" up -d --no-build --no-deps database identity application');
  assert.ok(migration > 0 && operations > migration && startup > operations);
  assert.ok(installer.includes('scripts/postgres-operations.mjs deploy/postgres-operations.sql'));
});

test('actual private shell hook accepts only a complete successful receipt and keeps credentials in the container', () => {
  for (const fault of ['', 'failed', 'empty', 'truncated', 'noisy', 'oversized', 'nul', 'missing']) {
    const root = mkdtempSync(join(tmpdir(), 'operations-private-'));
    try {
      mkdirSync(join(root, 'deploy'));
      if (fault !== 'missing') writeFileSync(join(root, 'deploy/postgres-operations.sql'), sql);
      const source = String.raw`set -euo pipefail
root=$QA_ROOT;compose=(compose -f fixture.yaml)
run_docker(){
  printf '%s\n' "$@" > "$QA_ROOT/arguments"
  cat > "$QA_ROOT/input"
  case "$QA_FAULT" in
    failed) printf 'MILVAGO-POSTGRES-OPERATIONS/1 ready\n';return 1 ;;
    empty) return 0 ;;
    truncated) printf 'MILVAGO-POSTGRES-OPERATIONS/1 ready';return 0 ;;
    noisy) printf 'noise\nMILVAGO-POSTGRES-OPERATIONS/1 ready\n';return 0 ;;
    nul) printf 'MILVAGO-POSTGRES-OPERATIONS/1 ready\000\n';return 0 ;;
    oversized) printf 'x%.0s' {1..200};return 0 ;;
  esac
  printf 'MILVAGO-POSTGRES-OPERATIONS/1 ready\n'
}
` + functionSource + '\nif prepare_postgres_operations;then printf started;else printf refused;fi\n';
      writeFileSync(join(root, 'check.sh'), source);
      const result = spawnSync('/bin/bash', [join(root, 'check.sh')], { encoding: 'utf8', timeout: 5000, maxBuffer: 4096,
        env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, TMPDIR: root, QA_ROOT: root, QA_FAULT: fault } });
      assert.ok(!result.error); assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, fault ? 'refused' : 'started');
      if (fault !== 'missing') {
        assert.equal(result.stderr, '');
        assert.deepEqual(readFileSync(join(root, 'input')), sql);
        const args = readFileSync(join(root, 'arguments'), 'utf8');
        assert.ok(args.startsWith('compose\n-f\nfixture.yaml\nexec\n-T\n--user\n999:999\ndatabase\nsh\n-c\n'));
        assert.ok(args.endsWith('\noperations-bootstrap\nmilvago\n'));
        assert.match(args, /env -i .*PGPASSWORD="\$POSTGRES_PASSWORD" timeout 25 psql -X -w -qAt/);
      }
    } finally { rmSync(root, { recursive: true, force: true }); }
  }
});
