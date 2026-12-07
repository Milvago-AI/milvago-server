import assert from 'node:assert/strict';
import test from 'node:test';
import { validateBackupRelease, validateIdentityRelease } from './backup-release.mjs';

const expected = () => ({ repository: 'registry.example.invalid/milvago/backup', tag: '1.2.3', source_commit: 'a'.repeat(40) });
const metadata = () => ({ image: expected().repository + ':1.2.3@sha256:' + 'b'.repeat(64),
  native_digest: 'c'.repeat(64), source_commit: expected().source_commit });
const invalid = error => error.message === 'Invalid backup release metadata.';

test('identity release metadata binds its own package and source without native backup authority', () => {
  const policy = { ...expected(), repository: 'registry.example.invalid/milvago/identity' };
  const input = { image: policy.repository + ':1.2.3@sha256:' + 'b'.repeat(64), source_commit: policy.source_commit };
  const bound = validateIdentityRelease(input, policy);
  assert.deepEqual(bound, input);
  assert.ok(Object.isFrozen(bound));
  input.image = 'latest';
  assert.ok(bound.image.startsWith(policy.repository + ':1.2.3@sha256:'));
  const development = { ...policy, tag: 'sha-' + policy.source_commit };
  assert.equal(validateIdentityRelease({ ...bound, image: policy.repository + ':' + development.tag + '@sha256:' + 'b'.repeat(64) }, development).source_commit, policy.source_commit);
});

test('identity metadata rejects foreign, noncanonical, inherited and unexpected authority', () => {
  const policy = { ...expected(), repository: 'registry.example.invalid/milvago/identity' };
  const input = { image: policy.repository + ':1.2.3@sha256:' + 'b'.repeat(64), source_commit: policy.source_commit };
  const reject = error => error.message === 'Invalid identity release metadata.';
  for (const value of [null, [], Buffer.from([137, 80, 78, 71]), Object.create(input), {}, { ...input, native_digest: 'c'.repeat(64) },
    { ...input, source_commit: 'd'.repeat(40) }, { ...input, image: metadata().image },
    ...['latest', 'B'.repeat(64), '0'.repeat(64), 'b'.repeat(64) + '\n'].map(value => ({ ...input, image: policy.repository + ':1.2.3@sha256:' + value }))]) {
    assert.throws(() => validateIdentityRelease(value, policy), reject);
  }
  for (const value of [undefined, [], Object.create(policy), { ...policy, tag: 'latest' }, { ...policy, repository: 'https://registry.example.invalid/identity' },
    { ...policy, tag: 'sha-' + 'e'.repeat(40) }, { ...policy, source_commit: '0'.repeat(40) }]) {
    assert.throws(() => validateIdentityRelease(input, value), reject);
  }
});

test('release metadata binds the exact image, native binary and revision without sharing mutable input', () => {
  const input = metadata();
  const result = validateBackupRelease(input, expected());
  assert.deepEqual(result, input);
  assert.ok(Object.isFrozen(result));
  input.image = 'latest';
  assert.equal(result.image, metadata().image);
});

test('development tags must carry the same full source revision', () => {
  const policy = { ...expected(), tag: 'sha-' + expected().source_commit };
  const input = { ...metadata(), image: policy.repository + ':' + policy.tag + '@sha256:' + 'b'.repeat(64) };
  assert.equal(validateBackupRelease(input, policy).source_commit, policy.source_commit);
  assert.throws(() => validateBackupRelease(input, { ...policy, tag: 'sha-' + 'd'.repeat(40) }), invalid);
});

test('media, inherited fields, arrays, missing keys and unknown keys cannot become release metadata', () => {
  for (const input of [null, [], 'image/png', Buffer.from([137,80,78,71]), {}, Object.create(metadata()),
    { ...metadata(), extra: true }, { image: metadata().image, native_digest: metadata().native_digest }]) {
    assert.throws(() => validateBackupRelease(input, expected()), invalid);
  }
  for (const policy of [null, [], {}, Object.create(expected()), { ...expected(), extra: true }]) {
    assert.throws(() => validateBackupRelease(metadata(), policy), invalid);
  }
});

test('an authority from a different package, version or source revision is refused', () => {
  for (const input of [{ ...metadata(), image: metadata().image.replace('/backup:', '/different:') },
    { ...metadata(), image: metadata().image.replace(':1.2.3@', ':1.2.4@') },
    { ...metadata(), source_commit: 'd'.repeat(40) }]) {
    assert.throws(() => validateBackupRelease(input, expected()), invalid);
  }
});

test('native, image and source digests require canonical nonzero hexadecimal values', () => {
  for (const field of ['native_digest', 'source_commit']) {
    const length = field === 'source_commit' ? 40 : 64;
    for (const value of [null, [], 'a'.repeat(length - 1), 'A'.repeat(length), '0'.repeat(length), 'g'.repeat(length)]) {
      assert.throws(() => validateBackupRelease({ ...metadata(), [field]: value }, expected()), invalid);
    }
  }
  for (const value of ['latest', 'b'.repeat(63), 'B'.repeat(64), '0'.repeat(64), 'b'.repeat(65), 'b'.repeat(64) + '\n']) {
    assert.throws(() => validateBackupRelease({ ...metadata(), image: expected().repository + ':1.2.3@sha256:' + value }, expected()), invalid);
  }
});

test('repository and version inputs cannot inject a URL, shell fragment, path traversal or another tag', () => {
  for (const repository of ['https://registry.example.invalid/backup', 'registry.example.invalid/a/../backup',
    'registry.example.invalid/a//backup', 'registry.example.invalid/a:other/backup', 'registry.example.invalid/a;command',
    'registry.example.invalid:65536/backup', 'registry..example.invalid/backup', 'registry.example.invalid/-backup',
    'registry.-example.invalid/backup', Array(5).fill('a'.repeat(63)).join('.') + '/backup',
    'a'.repeat(401), 'registry.example.invalid/backup\n']) {
    assert.throws(() => validateBackupRelease(metadata(), { ...expected(), repository }), invalid);
  }
  for (const tag of ['latest', 'v1.2.3', '01.2.3', '1.2', '1.2.3\n', '@sha256:' + 'b'.repeat(64), '1'.repeat(129)]) {
    assert.throws(() => validateBackupRelease(metadata(), { ...expected(), tag }), invalid);
  }
});

test('an explicitly expected private registry port still requires its exact pinned image', () => {
  const policy = { ...expected(), repository: 'registry.example.invalid:5443/milvago/backup' };
  const input = { ...metadata(), image: policy.repository + ':1.2.3@sha256:' + 'b'.repeat(64) };
  assert.equal(validateBackupRelease(input, policy).image, input.image);
  assert.throws(() => validateBackupRelease(metadata(), policy), invalid);
});

test('malformed metadata never appears in validation errors', () => {
  const value = 'synthetic-private-marker-do-not-echo';
  for (const input of [{ ...metadata(), image: value }, { ...metadata(), native_digest: value }]) {
    assert.throws(() => validateBackupRelease(input, expected()), error => invalid(error) && !String(error).includes(value));
  }
});
