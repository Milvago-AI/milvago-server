import test from 'node:test';
import assert from 'node:assert/strict';
import { parseInstallationDatabaseOrigin } from './install-origin.mjs';

const prefix = 'MILVAGO-DATABASE-ORIGIN/1 ';
const parse = text => parseInstallationDatabaseOrigin(Buffer.from(text));

test('database origin preserves exact confirmed value and keeps incomplete states distinct', () => {
  for (const state of ['uninitialized', 'unconfirmed']) {
    const result = parse(prefix + state + '\n');
    assert.deepEqual(result, { state });
    assert.equal(Object.isFrozen(result), true);
    assert.equal(Object.hasOwn(result, 'origin'), false);
  }
  for (const origin of ['https://console.example.test', 'https://console.example.test:8443',
    'http://localhost:4120', 'https://[2001:db8::1]:8443', 'https://xn--bcher-kva.example']) {
    const result = parse(prefix + 'confirmed ' + origin + '\n');
    assert.deepEqual(result, { state: 'confirmed', origin });
    assert.equal(Object.isFrozen(result), true);
  }
});

test('malformed, ambiguous, noncanonical and injected frames cannot become an origin', () => {
  const origin = 'https://console.example.test';
  const valid = prefix + 'confirmed ' + origin + '\n';
  for (const text of ['', '\ufeff' + valid, valid.trimEnd(), valid + '\n', valid + valid,
    valid.replace('\n', '\r\n'), valid + '\0', ' ' + valid, valid + ' ',
    prefix + 'unconfirmed ' + origin + '\n', prefix + 'uninitialized ' + origin + '\n',
    prefix + 'CONFIRMED ' + origin + '\n', prefix + 'invalid\n',
    '{"state":"confirmed","origin":"' + origin + '"}\n',
    ...['', origin + '/', origin + '/path', origin + '?', origin + '?a=b', origin + '#', origin + '#frag',
      'https://user@console.example.test', 'https://user:secret@console.example.test',
      'https://CONSOLE.example.test', 'HTTPS://console.example.test', origin + ':443',
      'https://console.example.test:0443', 'https:\\console.example.test',
      'file:///scratch/a', 'data:text/plain,test', 'javascript:alert(1)', '//console.example.test',
      'https://bücher.example', origin + '\n' + prefix + 'unconfirmed', origin + '\t',
      'https://a\0.example', 'https://console.example.test\x7f', 'https://a'.repeat(300)]
      .map(value => prefix + 'confirmed ' + value + '\n')]) {
    assert.throws(() => parse(text), /Database public origin is unavailable/);
  }
  for (const value of [undefined, null, '', {}, [], new Uint8Array([1]),
    Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.from([0xc3, 0x28]), Buffer.alloc(2113)]) {
    assert.throws(() => parseInstallationDatabaseOrigin(value), /Database public origin is unavailable/);
  }
});

test('untrusted input never appears in the public error', () => {
  const marker = 'sensitive-fixture-marker';
  for (const value of [prefix + 'confirmed https://user:' + marker + '@example.test\n',
    prefix + 'confirmed https://example.test/' + marker + '\n']) {
    assert.throws(() => parse(value), error => !error.message.includes(marker)
      && error.message === 'Database public origin is unavailable; preserve the installation and retry safely.');
  }
});

test('every truncated frame and every control character in a confirmed origin is refused', () => {
  for (const frame of [prefix + 'uninitialized\n', prefix + 'unconfirmed\n',
    prefix + 'confirmed https://existing.example.test\n']) {
    for (let length = 0; length < frame.length; length++) assert.throws(() => parse(frame.slice(0, length)));
  }
  for (const code of [...Array(33).keys(), 127]) {
    assert.throws(() => parse(prefix + 'confirmed https://existing' + String.fromCharCode(code) + '.example.test\n'));
  }
});

test('canonical URL hosts cannot carry configuration templates, wildcards or punctuation', () => {
  for (const origin of ['https://a{$fixture}.example.test', 'https://a${fixture}.example.test',
    'https://*.example.test', 'https://a,b.example.test', 'https://a!b.example.test', 'https://a~b.example.test']) {
    assert.equal(new URL(origin).origin, origin);
    assert.throws(() => parse(prefix + 'confirmed ' + origin + '\n'), /Database public origin is unavailable/);
  }
});
