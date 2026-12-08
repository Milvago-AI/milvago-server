import assert from 'node:assert/strict';
import test from 'node:test';
import { renderPgBackRestTLSConfiguration, pgBackRestScheduleUTC } from './pgbackrest-policy.mjs';

function fixture() {
  return {
    stanza: 'milvago',
    database: { path: '/var/lib/postgresql/19/docker', socket: '/var/run/postgresql', port: 5432, user: 'milvago_backup', database: 'milvago' },
    repositories: [1, 2].map(n => ({
      host: `repo${n}.invalid`, port: 8432, path: '/srv/pgbackrest/milvago',
      hostConfigFile: '/run/pgbackrest/pgbackrest.conf',
      caFile: `/run/backup/repo${n}-ca.pem`, clientCertFile: `/run/backup/repo${n}-client.pem`,
      clientKeyFile: `/run/backup/repo${n}-client.key`, cipherKey: `fixture_repository_${n}_` + 'x'.repeat(40),
    })),
  };
}

function refuse(input) {
  assert.throws(() => renderPgBackRestTLSConfiguration(input), error =>
    error.message === 'Invalid pgBackRest configuration.' && !error.message.includes('fixture_repository'));
}

test('both remote repositories retain the PITR window and verify mutual TLS', () => {
  const input = fixture();
  const config = renderPgBackRestTLSConfiguration(input);
  const options = Object.fromEntries(config.split('\n').filter(line => line.includes('=')).map(line => {
    const n = line.indexOf('='); return [line.slice(0, n), line.slice(n + 1)];
  }));
  for (const n of [1, 2]) {
    assert.equal(options[`repo${n}-retention-full-type`], 'time');
    assert.equal(options[`repo${n}-retention-full`], '35');
    assert.equal(options[`repo${n}-host-type`], 'tls');
    assert.equal(options[`repo${n}-host-config`], input.repositories[n - 1].hostConfigFile);
    assert.equal(options[`repo${n}-cipher-type`], 'aes-256-cbc');
    assert.ok(options[`repo${n}-host-ca-file`]);
    assert.ok(options[`repo${n}-host-key-file`]);
    assert.equal(options[`repo${n}-retention-archive`], undefined);
  }
  assert.equal(options['archive-async'], 'y');
  assert.equal(options['spool-path'], '/var/spool/pgbackrest');
  assert.equal(options['archive-get-queue-max'], '32MiB');
  assert.equal(options['io-timeout'], '10');
  assert.equal(options['archive-check'], 'y');
  assert.equal(options['checksum-page'], 'y');
  assert.equal(options['checksum-page-error'], 'y');
  assert.equal(options['lock-path'], '/tmp/pgbackrest-lock');
  assert.equal(options['archive-push-queue-max'], undefined);
  assert.ok(!Object.keys(options).some(key => key.includes('exclude') || key.includes('verify-tls')));
  assert.equal(renderPgBackRestTLSConfiguration(input), config);
});

test('weekly full, daily differential and six-hour incremental slots do not collide', () => {
  assert.deepEqual(pgBackRestScheduleUTC, [
    { type: 'full', cron: '0 0 * * 0' }, { type: 'diff', cron: '0 0 * * 1-6' }, { type: 'incr', cron: '0 6,12,18 * * *' },
  ]);
  assert.ok(Object.isFrozen(pgBackRestScheduleUTC) && pgBackRestScheduleUTC.every(Object.isFrozen));
});

test('images, arrays, missing fields, inherited and unknown options are refused', () => {
  for (const input of [undefined, null, [], Buffer.from('PNG'), 'image/png', 42, {}, Object.create(fixture()),
    { ...fixture(), 'archive-push-queue-max': '1MiB' }, { ...fixture(), repositories: [] },
    { ...fixture(), repositories: [fixture().repositories[0]] },
    { ...fixture(), repositories: [...fixture().repositories, fixture().repositories[0]] }]) refuse(input);
});

test('line breaks and configuration injection are refused in every text field', () => {
  for (const suffix of ['\n', '\r', '\r\n', '\0', '\t', '\n[global]\narchive-check=n', ' # injected']) {
    let input = fixture(); input.stanza += suffix; refuse(input);
    for (const key of ['path', 'socket', 'user', 'database']) {
      input = fixture(); input.database[key] += suffix; refuse(input);
    }
    for (const key of ['host', 'path', 'hostConfigFile', 'caFile', 'clientCertFile', 'clientKeyFile', 'cipherKey']) {
      input = fixture(); input.repositories[0][key] += suffix; refuse(input);
    }
  }
});

test('paths are absolute, bounded and cannot traverse or interpolate a shell', () => {
  for (const value of ['../repo', '/', '/a/../b', '/a/./b', '/a//b', '/a/', '/a/$(id)', '/a/`id`', '/a/;id', '/a/"x"', '/a/\\b', '/x'.repeat(300)]) {
    for (const key of ['path', 'hostConfigFile', 'caFile', 'clientCertFile', 'clientKeyFile']) {
      const input = fixture(); input.repositories[0][key] = value; refuse(input);
    }
  }
});

test('repository secrets and private keys are distinct and never appear in errors', () => {
  for (const key of ['host', 'cipherKey', 'clientKeyFile']) {
    const input = fixture(); input.repositories[1][key] = input.repositories[0][key]; refuse(input);
  }
  for (const value of ['', 'short', 'x'.repeat(129), 'x'.repeat(50) + '=', Buffer.from('fixture_repository'), { type: 'image/png' }]) {
    const input = fixture(); input.repositories[0].cipherKey = value; refuse(input);
  }
});

test('ports require unprivileged integral numbers, and hostnames are canonical', () => {
  for (const value of [-1, 0, 443, 65536, '8432', NaN, Infinity, 8432.5, [], null]) {
    let input = fixture(); input.database.port = value; refuse(input);
    input = fixture(); input.repositories[0].port = value; refuse(input);
  }
  for (const value of ['https://repo.invalid', 'repo.invalid:8432', 'REPO.invalid', 'repo.invalid.', '-repo.invalid', 'repo-.invalid', 'repo..invalid', 'r'.repeat(64) + '.invalid']) {
    const input = fixture(); input.repositories[0].host = value; refuse(input);
  }
});
