import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const workflow = readFileSync(new URL('../.github/workflows/ghcr.yml', import.meta.url), 'utf8');
const installer = readFileSync(new URL('../install-private.sh', import.meta.url), 'utf8');
function step(name) {
  const marker = '      - name: ' + name + '\n';
  assert.equal(workflow.split(marker).length, 2);
  const block = workflow.slice(workflow.indexOf(marker) + marker.length).split(/\n      - /, 1)[0];
  const index = block.indexOf('        run: |\n');
  assert.ok(index >= 0);
  return block.slice(index + '        run: |\n'.length).split('\n')
    .filter(line => line.trim()).map(line => { assert.ok(line.startsWith('          ')); return line.slice(10); }).join('\n');
}

function run(script, prefix, changes = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'milvago-backup-publication-'));
  try {
    const paths = Object.fromEntries(['output', 'summary', 'calls'].map(name => [name, join(directory, name)]));
    for (const path of Object.values(paths)) writeFileSync(path, '');
    const result = spawnSync('/usr/bin/bash', ['-eu', '-c', prefix + '\n' + script], { encoding: 'utf8',
      timeout: 5000, maxBuffer: 32768, env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: directory, TMPDIR: directory,
        GITHUB_OUTPUT: paths.output, GITHUB_STEP_SUMMARY: paths.summary, COMMAND_LOG: paths.calls,
        IMAGE: 'ghcr.io/milvago-ai/milvago-server:1.2.3', BACKUP_IMAGE: 'ghcr.io/milvago-ai/milvago-server-backup:1.2.3',
        IDENTITY_IMAGE: 'ghcr.io/milvago-ai/milvago-server-identity:1.2.3',
        EXISTING: '', BACKUP_EXISTING: '', IDENTITY_EXISTING: '', GITHUB_SHA: 'a'.repeat(40), VERSION: '1.2.3', GITHUB_REPOSITORY: 'Milvago-AI/milvago-server',
        COMMUNITY_COSIGN_PRIVATE_KEY: 'synthetic-ci-key-never-echo', COSIGN_PASSWORD: 'synthetic-ci-secret-never-echo',
        NATIVE_RESULT: 'd'.repeat(64), MODE: 'success', ...changes } });
    assert.ok(!result.error, 'bounded shell fixture did not terminate');
    const output = readFileSync(paths.output, 'utf8'), calls = readFileSync(paths.calls, 'utf8');
    for (const secret of ['synthetic-ci-key-never-echo', 'synthetic-ci-secret-never-echo']) {
      assert.ok(!(result.stdout + result.stderr + output + calls).includes(secret));
    }
    return { ...result, output, calls };
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

const signing = `
docker() {
  printf 'docker:%s\n' "$1" >> "$COMMAND_LOG"
  case "$1" in
    push) return 0 ;;
    image)
      test "$2" = inspect
      case "$5" in
        "$IMAGE") printf '%s@sha256:%064d\n' "\${IMAGE%:*}" 1 ;;
        "$BACKUP_IMAGE") printf '%s@sha256:%064d\n' "\${BACKUP_IMAGE%:*}" 2 ;;
        "$IDENTITY_IMAGE") printf '%s@sha256:%064d\n' "\${IDENTITY_IMAGE%:*}" 3 ;;
        *) return 91 ;;
      esac ;;
    run)
      grep -Fqx "verify:$BACKUP_IMAGE@sha256:$(printf '%064d' 2)" "$COMMAND_LOG" || return 92
      test "\${@: -1}" = binary-digest
      printf '%s' "$NATIVE_RESULT" ;;
    *) return 93 ;;
  esac
}
cosign() {
  case "$1" in sign|verify) ;; *) return 94 ;; esac
  if [ "$MODE" = bad-signature ] && [ "$1" = verify ] && [[ "\${@: -1}" == "$BACKUP_IMAGE@"* ]]; then return 61; fi
  if [ "$MODE" = bad-identity-signature ] && [ "$1" = verify ] && [[ "\${@: -1}" == "$IDENTITY_IMAGE@"* ]]; then return 62; fi
  printf '%s:%s\n' "$1" "\${@: -1}" >> "$COMMAND_LOG"
}
`;

test('publication authenticates all three images and emits canonical public identities', () => {
  const result = run(step('Publish and sign image'), signing);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.output.includes('backup_native_digest=' + 'd'.repeat(64) + '\n'));
  assert.ok(result.output.includes('backup_digest=sha256:' + '0'.repeat(63) + '2\n'));
  assert.ok(result.output.includes('identity_digest=sha256:' + '0'.repeat(63) + '3\n'));
  assert.ok(result.calls.includes('verify:ghcr.io/milvago-ai/milvago-server-identity:1.2.3@sha256:' + '0'.repeat(63) + '3\n'));
  assert.equal(result.calls.split('docker:run\n').length, 2);
  const scan = workflow.indexOf('      - name: Scan image before publishing\n');
  assert.ok(scan >= 0 && scan < workflow.indexOf('      - name: Publish and sign image\n'));
});

test('a failed identity signature emits no admitted identity digest', () => {
  const result = run(step('Publish and sign image'), signing, { MODE: 'bad-identity-signature' });
  assert.notEqual(result.status, 0);
  assert.ok(!result.output.includes('identity_digest='));
});

test('an immutable identity from another source cannot be retagged or rebuilt', () => {
  const result = run(step('Build or reuse immutable identity runtime'), `
docker() {
  printf 'docker:%s\\n' "$1" >> "$COMMAND_LOG"
  case "$1" in pull) return 0 ;; image) printf '%040d\\n' 1 ;; *) return 91 ;; esac
}`, { EXISTING: 'synthetic-existing-reference' });
  assert.notEqual(result.status, 0);
  assert.ok(!result.calls.includes('docker:tag') && !result.calls.includes('docker:build'));
});

test('identity build checks nonroot runtime and the patched PostgreSQL package', () => {
  const commands = `
docker() {
  printf 'docker:%s\\n' "$1" >> "$COMMAND_LOG"
  case "$1" in
    build) return 0 ;;
    image)
      if [[ "$4" == '{{.Config.User}}' ]]; then printf 65532:65532
      elif [ "$MODE" = old-engine ]; then printf 18.6-1.pgdg13+2
      else printf 19.0-2.pgdg13+1; fi ;;
    *) return 91 ;;
  esac
}`;
  const result = run(step('Build or reuse immutable identity runtime'), commands);
  assert.equal(result.status, 0, result.stderr);
  assert.notEqual(run(step('Build or reuse immutable identity runtime'), commands, { MODE: 'old-engine' }).status, 0);
});

test('a failed backup signature prevents native execution and release outputs', () => {
  const result = run(step('Publish and sign image'), signing, { MODE: 'bad-signature' });
  assert.notEqual(result.status, 0);
  assert.ok(!result.calls.includes('docker:run'));
  assert.ok(!result.output.includes('backup_digest=') && !result.output.includes('backup_native_digest='));
});

test('invalid, zero and multiline native identities cannot inject workflow output', () => {
  for (const value of ['PNG', '0'.repeat(64), 'A'.repeat(64), 'd'.repeat(64) + '\nbackup_digest=synthetic-injection']) {
    const result = run(step('Publish and sign image'), signing, { NATIVE_RESULT: value });
    assert.notEqual(result.status, 0);
    assert.ok(!result.output.includes('backup_digest=') && !result.output.includes('backup_native_digest='));
    assert.ok(!result.stdout.includes('synthetic-injection') && !result.stderr.includes('synthetic-injection'));
  }
});

test('an immutable backup from another source cannot be retagged or rebuilt', () => {
  const commands = `
docker() {
  printf 'docker:%s\n' "$1" >> "$COMMAND_LOG"
  case "$1" in
    pull) return 0 ;;
    image) printf '%040d\n' 1 ;;
    *) return 91 ;;
  esac
}`;
  const result = run(step('Build or reuse immutable backup runtime'), commands, { EXISTING: 'synthetic-existing-reference' });
  assert.notEqual(result.status, 0);
  assert.ok(!result.calls.includes('docker:tag') && !result.calls.includes('docker:build'));
});

test('development publication requires a private package for each image before registry login', () => {
  const check = step('Reject a public development package before pushing');
  const probe = `gh() {
    if [[ "$2" == *"/$TEST_PACKAGE" ]]; then
      [[ "$VISIBILITY" != missing ]] || return 1
      printf '%s' "$VISIBILITY"
    else
      printf private
    fi
  }`;
  const packages = { PACKAGE: 'milvago-server-dev', BACKUP_PACKAGE: 'milvago-server-dev',
    IDENTITY_PACKAGE: 'milvago-server-dev' };
  for (const key of Object.keys(packages)) {
    const name = key.toLowerCase();
    for (const visibility of ['private', 'public', 'internal', 'missing', '']) {
      const result = run(check, probe, { ...packages, [key]: name, TEST_PACKAGE: name,
        GITHUB_REPOSITORY_OWNER: 'fixture-owner', VISIBILITY: visibility });
      assert.equal(result.status === 0, visibility === 'private', name + ' ' + visibility);
    }
  }
});

test('dev signing rechecks the exact three image destinations after build and scan', () => {
  const name = 'Recheck private development destinations immediately before signing';
  const check = step(name);
  const marker = '      - name: ' + name;
  const block = workflow.slice(workflow.indexOf(marker));
  assert.ok(workflow.indexOf(marker) > workflow.indexOf('      - name: Scan image before publishing'));
  assert.ok(block.startsWith(marker + "\n        if: github.ref_name == 'dev'\n"));
  assert.equal(block.split('\n      - name: ')[1].split('\n')[0], 'Publish and sign image');
  const probe = `gh() {
    [[ "$1" == api && "$3" == --jq && "$4" == .visibility ]] || return 1
    printf '%s\\n' "$2" >> "$COMMAND_LOG"
    if [[ "$2" == *"/$TEST_PACKAGE" ]]; then
      if [[ "$VISIBILITY" == missing ]]; then printf private; return 1; fi
      printf '%s' "$VISIBILITY"
    else
      printf private
    fi
  }`;
  const packages = { IMAGE: 'milvago-server-dev', BACKUP_IMAGE: 'milvago-server-dev', IDENTITY_IMAGE: 'milvago-server-dev' };
  const prefixes = { IMAGE: '', BACKUP_IMAGE: 'backup-', IDENTITY_IMAGE: 'identity-' };
  const env = { GITHUB_REPOSITORY_OWNER: 'fixture-owner' };
  for (const [key, pkg] of Object.entries(packages)) {
    env[key] = 'ghcr.io/milvago-ai/' + pkg + ':' + prefixes[key] + 'sha-' + 'a'.repeat(40);
  }
  const ok = run(check, probe, { ...env, TEST_PACKAGE: 'unused', VISIBILITY: '' });
  assert.equal(ok.status, 0);
  assert.deepEqual(ok.calls.trim().split('\n'), Object.values(packages).map(pkg =>
    'orgs/fixture-owner/packages/container/' + pkg));
  for (const [key, pkg] of Object.entries(packages)) {
    for (const visibility of ['public', 'internal', 'missing', '']) {
      const result = run(check, probe, { ...env, TEST_PACKAGE: pkg, VISIBILITY: visibility });
      assert.notEqual(result.status, 0, pkg + ' ' + visibility);
    }
    for (const wrong of ['', env[key].replace('ghcr.io/', 'other.invalid/'),
      env[key].replace('sha-', 'other-'), key === 'IMAGE' ? env.BACKUP_IMAGE : env.IMAGE, env[key].replace('-dev:', ':')]) {
      assert.notEqual(run(check, probe, { ...env, [key]: wrong, TEST_PACKAGE: 'unused', VISIBILITY: '' }).status, 0);
    }
  }
});


test('development visibility is checked for the backup package as well as the application', () => {
  const prefix = `
gh() {
  printf '%s\n' "$2" >> "$COMMAND_LOG"
  if [[ "$2" == *"/$BACKUP_PACKAGE" ]]; then printf public; else printf private; fi
}`;
  const result = run(step('Enforce package visibility'), prefix,
    { PACKAGE: 'app-dev', BACKUP_PACKAGE: 'backup-dev', IDENTITY_PACKAGE: 'identity-dev', GITHUB_REPOSITORY_OWNER: 'fixture-owner', PRODUCTION: 'false' });
  assert.notEqual(result.status, 0);
  assert.ok(result.calls.includes('/app-dev\n') && result.calls.includes('/backup-dev\n'));
});

test('development visibility refuses a public identity package', () => {
  const result = run(step('Enforce package visibility'), `
gh() {
  printf '%s\\n' "$2" >> "$COMMAND_LOG"
  if [[ "$2" == *"/$IDENTITY_PACKAGE" ]]; then printf public; else printf private; fi
}`, { PACKAGE: 'app-dev', BACKUP_PACKAGE: 'backup-dev', IDENTITY_PACKAGE: 'identity-dev',
    GITHUB_REPOSITORY_OWNER: 'fixture-owner', PRODUCTION: 'false' });
  assert.notEqual(result.status, 0);
  assert.ok(result.calls.includes('/identity-dev\n'));
});

test('installer signature, revision and native identity failures block before private configuration generation', () => {
  const begin = installer.indexOf("printf 'Verifying the backup runtime signature and native binary identity");
  const end = installer.indexOf("\nprintf 'Verifying the identity storage controller signature", begin);
  assert.ok(begin > 0 && end > begin);
  const prefix = `
root=/public-fixture
backup_install_enabled=0
auth_dir=/public-fixture-auth
COSIGN_IMAGE=synthetic-cosign-image
SOURCE_COMMIT="$GITHUB_SHA"
BACKUP_NATIVE_DIGEST=$(printf '%064d' 4)
fail() { printf '%s\n' "$1" >&2; exit 1; }
run_docker() {
  printf 'installer:%s\n' "$1" >> "$COMMAND_LOG"
  case "$1" in
    pull) return 0 ;;
    image) if [ "$MODE" = bad-revision ]; then printf '%040d' 1; else printf '%s' "$SOURCE_COMMIT"; fi ;;
    run)
      if [[ " $* " == *" $COSIGN_IMAGE "* ]]; then
        test "$MODE" != bad-signature
      else
        printf 'native-executed\n' >> "$COMMAND_LOG"
        if [ "$MODE" = bad-native ]; then printf '%064d' 5; else printf '%064d' 4; fi
      fi ;;
    *) return 91 ;;
  esac
}`;
  for (const mode of ['success', 'bad-signature', 'bad-revision', 'bad-native']) {
    const result = run(installer.slice(begin, end), prefix, { MODE: mode });
    assert.equal(result.status === 0, mode === 'success', result.stderr);
    if (mode === 'bad-signature' || mode === 'bad-revision') assert.ok(!result.calls.includes('native-executed'));
  }
});
