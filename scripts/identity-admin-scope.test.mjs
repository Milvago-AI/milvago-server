import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

// Exercise the exact fragment embedded in the installer's shell command.
// No network or filesystem API is passed to the fragment.
const installer = await readFile(new URL('../install-private.sh', import.meta.url), 'utf8');
const start = installer.indexOf('  const [management, duplicate] = await call(');
const end = installer.indexOf('  const requiredRoles = ', start);
assert.ok(start > 0 && end > start);
const fragment = installer.slice(start, end);
assert.ok(!fragment.includes("'"), 'a quote closes the surrounding shell argument');

async function migrate(fault, writes) {
  const client = { id: 'console' };
  const management = { id: 'management', clientId: 'milvago-management', protocol: 'openid-connect',
    publicClient: false, standardFlowEnabled: false, serviceAccountsEnabled: true,
    directAccessGrantsEnabled: false, implicitFlowEnabled: false };
  const scope = { id: 'admin-scope', name: 'kc-admin-api', protocol: 'openid-connect' };
  const service = { id: 'svc', username: 'service-account-milvago-management' };
  if (fault === 'console') management.id = client.id;
  if (fault === 'public') management.publicClient = true;
  if (fault === 'interactive') management.standardFlowEnabled = true;
  if (fault === 'password') management.directAccessGrantsEnabled = true;
  if (fault === 'implicit') management.implicitFlowEnabled = true;
  if (fault === 'wrong-client') management.clientId = 'different';
  if (fault === 'foreign-account') service.serviceAccountClientId = 'other';
  if (fault === 'human') service.username = 'human';
  if (fault === 'malformed') scope.id = 'not/a/scope';
  if (fault === 'wrong-protocol') scope.protocol = 'saml';
  const defaults = '/clients/management/default-client-scopes';
  let bound = fault === 'already';
  const call = async (path, method = 'GET') => {
    if (method !== 'GET') {
      writes.push([method, path]);
      assert.equal(path, defaults + '/admin-scope');
      assert.equal(method, 'PUT');
      bound = fault !== 'ignored';
      return;
    }
    switch (path) {
      case '/clients?clientId=milvago-management': return fault === 'duplicate' ? [management, management] : [management];
      case '/clients?clientId=realm-management': return [{ id: 'realm', clientId: 'realm-management' }];
      case '/clients/management/service-account-user': return service;
      case '/client-scopes': return fault === 'missing' ? [] : fault === 'ambiguous' ? [scope, scope] : [scope];
      case defaults: return bound ? [scope] : [];
      default: assert.fail('Unexpected scope request');
    }
  };
  await runInNewContext('(async () => {' + fragment + '})()', { call, client }, { timeout: 1000 });
}
test('repair the service client once and verify the binding', async () => {
  const writes = [];
  await migrate('', writes);
  await migrate('already', writes);
  assert.deepEqual(writes, [['PUT', '/clients/management/default-client-scopes/admin-scope']]);
  await assert.rejects(migrate('ignored', []), /not applied/);
});
test('refuse ambiguous or unsafe management bindings before any change', async () => {
  for (const fault of ['console','public','interactive','password','implicit','wrong-client',
    'foreign-account','human','duplicate','malformed','wrong-protocol','missing','ambiguous']) {
    const writes = [];
    await assert.rejects(migrate(fault, writes), /Keycloak/);
    assert.deepEqual(writes, [], fault);
  }
});

test('all private identity setup requests refuse redirects, including the bootstrap form', async () => {
  const section = installer.slice(installer.indexOf('  const base = "http://127.0.0.1:8080";',
    installer.indexOf('Configuring Keycloak redirects')), installer.indexOf('})().catch((error)', end));
  const source = section.slice(section.indexOf('  const identityRequest ='), section.indexOf('  const form ='));
  assert.equal(section.match(/\bfetch\s*\(/g)?.length, 1);
  assert.ok(section.includes('tokenResponse = await identityRequest('));
  const request = runInNewContext(source + '\nidentityRequest', {
    fetch: async (_url, options) => options.redirect,
  }, { timeout: 1000 });
  for (const method of ['GET', 'POST', 'PUT']) {
    assert.equal(await request('http://127.0.0.1:8080/', { method, redirect: 'follow' }), 'error');
  }
});
