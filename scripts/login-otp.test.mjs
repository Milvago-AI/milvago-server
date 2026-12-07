import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { runInNewContext } from 'node:vm';

const script = readFileSync(new URL('../deploy/theme/milvago/login/resources/js/milvago.js', import.meta.url), 'utf8');
const state = 'a'.repeat(43);

function otpPage({ clientState = state, selectedByDefault = false, fetchPreference } = {}) {
  const form = new EventTarget();
  const input = Object.assign(new EventTarget(), { value: '', form });
  const checkbox = { checked: false };
  const error = { hidden: true };
  const trust = { hidden: true, closest: () => form, querySelector: selector => selector === '[data-trust-device]' ? checkbox : error };
  const button = {};
  const posts = [];
  const preferenceRequests = [];
  const clientData = Buffer.from(JSON.stringify({ st: clientState })).toString('base64url');
  form.action = `https://console.example.test/realms/local/login-actions/authenticate?client_data=${clientData}`;
  form.requestSubmit = (submitter = null) => {
    const event = Object.assign(new Event('submit', { cancelable: true }), { submitter });
    if (form.dispatchEvent(event)) posts.push({ code: input.value, submitter });
  };
  const document = {
    cookie: '', readyState: 'complete', body: { dataset: {} },
    documentElement: { dataset: {}, classList: { add() {} } },
    querySelectorAll: selector => ({ '[data-login-trust]': [trust], '[data-auto-submit]': [input] })[selector] ?? [],
    addEventListener() {},
  };
  runInNewContext(script, {
    document, URL, atob, AbortSignal,
    fetch: async (url, options) => {
      preferenceRequests.push({ url, options });
      if (fetchPreference) return fetchPreference(options);
      return { ok: true, json: async () => ({ csrf_token: 'test-csrf', remember: selectedByDefault }) };
    },
  });
  return {
    checkbox, error, trust, button, posts, preferenceRequests,
    enter(value) {
      input.value = value;
      input.dispatchEvent(new Event('input'));
    },
    click() { form.requestSubmit(button); },
  };
}

test('clicks during and after automatic OTP submission send one Keycloak form', async () => {
  const pending = Promise.withResolvers();
  const page = otpPage({ fetchPreference: options => options.method === 'POST' ? pending.promise : {
    ok: true, json: async () => ({ csrf_token: 'test-csrf', remember: false }),
  } });
  await setImmediate();
  page.checkbox.checked = true;
  page.enter('12345');
  assert.equal(page.preferenceRequests.length, 1);
  page.enter('123 456');
  page.click();
  await setImmediate();
  assert.equal(page.posts.length, 0);
  assert.equal(page.preferenceRequests.length, 2);
  const { url, options } = page.preferenceRequests[1];
  assert.equal(url, `/auth/login/device-trust?state=${state}`);
  assert.equal(options.credentials, 'same-origin');
  assert.equal(options.headers['X-CSRF-Token'], 'test-csrf');
  assert.deepEqual(JSON.parse(options.body), { remember: true });
  pending.resolve({ ok: true });
  await setImmediate();
  page.click();
  page.enter('654321');
  assert.deepEqual(page.posts, [{ code: '123456', submitter: null }]);
  assert.equal(page.preferenceRequests.length, 2);
});

test('a manual submission keeps its submitter and blocks duplicates without a trust binding', () => {
  const page = otpPage({ clientState: 'invalid' });
  page.enter('12345');
  page.click();
  page.enter('123456');
  page.click();
  assert.deepEqual(page.posts, [{ code: '12345', submitter: page.button }]);
  assert.equal(page.preferenceRequests.length, 0);
});

test('ordinary MFA submits once when the option is unavailable', async () => {
  const page = otpPage({ fetchPreference: () => ({ ok: false }) });
  page.enter('123456');
  await setImmediate();
  page.click();
  assert.equal(page.trust.hidden, true);
  assert.equal(page.preferenceRequests.length, 1);
  assert.deepEqual(page.posts, [{ code: '123456', submitter: null }]);
});

test('a failed consent update leaves the OTP pending until the user retries', async () => {
  let writes = 0;
  const page = otpPage({ fetchPreference: options => options.method === 'POST' ? { ok: ++writes > 1 } : {
    ok: true, json: async () => ({ csrf_token: 'test-csrf', remember: true }),
  } });
  await setImmediate();
  assert.equal(page.checkbox.checked, true);
  page.checkbox.checked = false;
  page.enter('123456');
  await setImmediate();
  assert.equal(page.error.hidden, false);
  assert.equal(page.posts.length, 0);
  page.enter('654321');
  await setImmediate();
  assert.equal(page.error.hidden, true);
  assert.equal(writes, 2);
  assert.deepEqual(page.preferenceRequests.slice(1).map(({ options }) => JSON.parse(options.body)), [{ remember: false }, { remember: false }]);
  assert.deepEqual(page.posts, [{ code: '654321', submitter: null }]);
});
