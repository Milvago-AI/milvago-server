import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';

const id = '00000000-0000-4000-8000-000000000001';
const token = '00000000-0000-4000-8000-000000000002';
const session = { user: { id: 'synthetic-reader' }, organization: { id: 'synthetic-org' },
  permissions: ['events.read', 'audit.read'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const job = () => ({ id, family: 'events', state: 'complete', pages: 2, created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 86400000).toISOString(), from: '2026-01-01T00:00:00Z', until: '2026-02-01T00:00:00Z' });
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
function show(actor = session, only?: 'health' | 'ai-inventory') {
  return render(<Context.Provider value={{ session: actor, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only={only} /></Context.Provider>);
}
afterEach(() => { vi.restoreAllMocks(); });
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});

it('stays hidden when the module is absent', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response({ error: 'not_found' }, 404));
  const view = show();
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole('heading', { name: 'Historical requests' })).not.toBeInTheDocument();
  view.unmount();
});

it('prepares only advertised metadata, retains the idempotency key after lost acknowledgement and reads one authorized page at a time', async () => {
  vi.spyOn(crypto, 'randomUUID').mockReturnValue(token);
  let attempts = 0;
  const pages: string[] = [];
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    const path = String(input);
    if (path.endsWith('/capabilities')) return response({ families: ['events', 'unsupported'], metadata_only: true });
    if (options?.method === 'POST' && path === '/api/history/jobs') {
      if (++attempts === 1) throw new TypeError('synthetic connection loss');
      return response(job(), 202);
    }
    if (path.includes('/pages/')) {
      pages.push(path);
      const index = Number(path.slice(-1));
      return response({ id, pages: 2, page: index, items: [{ occurred_at: '2026-01-01T12:00:00Z', action: 'observed', provider: index ? 'second-page' : '<img src=x onerror=alert(1)>' }] });
    }
    throw new Error('Unexpected endpoint');
  });
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  const family = await screen.findByLabelText('Data');
  expect(family).toHaveValue('events');
  expect(screen.queryByRole('option', { name: 'Audit log' })).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Literal metadata search (optional)'), { target: { value: 'literal_%' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByRole('alert');
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByRole('button', { name: 'Read page 1 of 2' });
  const admissions = fetcher.mock.calls.filter(([input, options]) => String(input) === '/api/history/jobs' && options?.method === 'POST');
  expect(admissions).toHaveLength(2);
  for (const [, options] of admissions) {
    expect(options?.headers).toMatchObject({ 'Idempotency-Key': token, 'X-CSRF-Token': session.csrf_token });
    expect(JSON.parse(String(options?.body))).toMatchObject({ family: 'events', filters: { search: 'literal_%' }, include_content: false, include_identity: false });
  }
  expect(pages).toHaveLength(0);
  fireEvent.click(screen.getByRole('button', { name: 'Read page 1 of 2' }));
  expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument();
  expect(document.querySelector('img[src=x]')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  await screen.findByText('second-page');
  expect(screen.queryByText('<img src=x onerror=alert(1)>')).not.toBeInTheDocument();
  expect(pages).toEqual([`/api/history/jobs/${id}/pages/0`, `/api/history/jobs/${id}/pages/1`]);
});

it('rejects invalid dates and identifiers locally without submitting a job', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response({ families: ['audit'], metadata_only: true }));
  show();
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: '../other?cipher' } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  await screen.findByText('Enter a valid request identifier.');
  fireEvent.click(screen.getByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('From (UTC, included)'), { target: { value: '2020-01-01' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('Choose a past period of up to 1,095 days, with an end after its start.');
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('uses the real cancellation route and CSRF token, then withholds page controls', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events'], metadata_only: true });
    if (options?.method === 'POST') return response({ id, state: 'cancelled' });
    return response(job());
  });
  show();
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Cancel request' }));
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Read page 1 of 2' })).not.toBeInTheDocument());
  expect(fetcher.mock.calls.find(([input]) => String(input).endsWith('/cancel'))?.[1]).toMatchObject({ method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token } });
});

it('clears results after failed current authorization and never reads more pages automatically', async () => {
  let read = 0;
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events'], metadata_only: true });
    if (String(input).includes('/pages/')) {
      if (++read === 2) return response({ error: 'historical_authority_changed', message: 'Current access changed.' }, 409);
      return response({ id, page: 0, pages: 2, items: [{ provider: 'sensitive-result' }] });
    }
    return response(job());
  });
  show();
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 2' }));
  await screen.findByText('sensitive-result');
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  await screen.findByText('Current access changed.');
  expect(screen.queryByText('sensitive-result')).not.toBeInTheDocument();
  expect(read).toBe(2);
});

it('erases the workspace on actor change and aborts its pending request', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events'], metadata_only: true });
    return new Promise<Response>(() => {});
  });
  const view = show();
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  const other = { ...session, user: { ...session.user, id: 'other-synthetic-reader' } };
  view.rerender(<Context.Provider value={{ session: other, language: 'en', refreshSession: async () => {} }}><HistoricalJobs /></Context.Provider>);
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(3));
  expect(fetcher.mock.calls[1][1]?.signal?.aborted).toBe(true);
  expect(screen.getByLabelText('Request identifier')).toHaveValue('');
});


const healthActor = { ...session, permissions: ['policy.manage'] };
const healthJob = () => ({ ...job(), family: 'health' });
const providerFilter = 'Provider identifiers (optional, separated by commas)';
const deviceFilter = 'Device identifiers (optional, separated by commas)';

it('prepares a health request under policy authority and shows only whitelisted counters', async () => {
  vi.spyOn(crypto, 'randomUUID').mockReturnValue(token);
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    const path = String(input);
    if (path.endsWith('/capabilities')) return response({ families: ['audit', 'events', 'health'], metadata_only: true });
    if (path === '/api/history/jobs' && options?.method === 'POST') return response(healthJob(), 202);
    if (path.endsWith('/pages/0')) return response({ id, pages: 2, page: 0, items: [{
      id, received_at: '2026-01-01T12:00:00Z', catalog_state: '__proto__', payload: 'private-report-body',
      providers: [{ provider: 'synthetic', navigations: 7, prompts_network: 8, prompts_dom: 9, responses_dom: 2, candidates: 'private-candidate.example.invalid' }],
    }] });
    throw new Error('Unexpected endpoint');
  });
  show(healthActor, 'health');
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  expect(await screen.findByLabelText('Data')).toHaveValue('health');
  expect(screen.queryByRole('option', { name: 'Audit log' })).not.toBeInTheDocument();
  expect(screen.queryByLabelText('Literal metadata search (optional)')).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText(providerFilter), { target: { value: 'synthetic, other, synthetic' } });
  fireEvent.change(screen.getByLabelText(deviceFilter), { target: { value: id.toUpperCase() } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 2' }));
  const summary = await screen.findByText('Providers: 1');
  const details = summary.closest('details');
  expect(details).not.toBeNull();
  details!.open = true;
  fireEvent(details!, new Event('toggle'));
  expect(await within(details!).findByRole('listitem')).toHaveTextContent('synthetic · 7 navigations · 8 network prompts · 9 page prompts · 2 responses');
  expect(screen.queryByText(/private-candidate|private-report-body|__proto__/)).not.toBeInTheDocument();
  const admission = fetcher.mock.calls.find(([path, options]) => String(path) === '/api/history/jobs' && options?.method === 'POST')?.[1];
  expect(admission?.headers).toMatchObject({ 'Idempotency-Key': token, 'X-CSRF-Token': session.csrf_token });
  expect(JSON.parse(String(admission?.body))).toMatchObject({ family: 'health', include_content: false, include_identity: false,
    filters: { providers: ['synthetic', 'other'], devices: [id] } });
});

it('does not submit malformed health identifiers', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['health'], metadata_only: true });
    return response(job());
  });
  show(healthActor, 'health');
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText(providerFilter), { target: { value: 'data:image/png;base64,AAAA' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('Enter up to 128 valid provider identifiers and 128 device identifiers.');
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('rejects malformed counters before rendering the page', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['health'], metadata_only: true });
    if (String(input).includes('/pages/')) return response({ id, pages: 2, page: 0, items: [{ providers: [{
      provider: 'synthetic', navigations: 'data:image/png', prompts_network: 0, prompts_dom: 0, responses_dom: 0,
    }] }] });
    return response(healthJob());
  });
  show(healthActor, 'health');
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 2' }));
  await screen.findByRole('alert');
  expect(screen.queryByText('Providers: 1')).not.toBeInTheDocument();
  expect(screen.queryByText('data:image/png')).not.toBeInTheDocument();
});

it('preserves DLP journal predicates and shows only typed historical rule metadata on demand', async () => {
  vi.spyOn(crypto, 'randomUUID').mockReturnValue(token);
  const markup = '<img src=x onerror=alert(1)>';
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    const path = String(input);
    if (path.endsWith('/capabilities')) return response({ families: ['events', 'dlp'], metadata_only: true });
    if (options?.method === 'POST') return response({ ...job(), family: 'dlp', pages: 1 }, 202);
    if (path.endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [{
      id: token, occurred_at: '2026-01-01T12:00:00Z', channel: 'browser', action: 'block', delivery: 'not_sent', policy_fingerprint: 'a'.repeat(64),
      decisions: [{ rule_id: 'rule-1', rule_revision: 7, rule_name: markup, mode: 'active', consequence: 'block',
        condition: 'true', scope: 'unknown', outcome: 'blocked', occurrences: 2, inspected_text: 'private-history-prompt' }],
      identity: 'private-history-person',
    }] });
    throw new Error('Unexpected endpoint');
  });
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Data'), { target: { value: 'dlp' } });
  for (const [label, value] of [
    ['AI usage surface', 'browser'], ['Action', 'block'], ['Transmission', 'not_sent'], ['DLP rule identifier', 'rule-1'],
    ['Mode', 'active'], ['Consequence', 'block'], ['DLP outcome', 'blocked'], ['Event identifier (optional)', id],
    ['Device identifiers (optional, separated by commas)', `${token}, ${token}`], ['Literal metadata search (optional)', 'literal_%'],
  ]) fireEvent.change(screen.getByLabelText(label, { exact: true }), { target: { value } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  const page = await screen.findByRole('button', { name: 'Read page 1 of 1' });
  const admission = fetcher.mock.calls.find(([input, options]) => String(input) === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(admission?.[1]?.body))).toMatchObject({ family: 'dlp', include_content: false, include_identity: false,
    filters: { devices: [token], kinds: ['block'], search: 'literal_%',
      dlp: { channel: 'browser', delivery: 'not_sent', rule_id: 'rule-1', mode: 'active', consequence: 'block', outcome: 'blocked', event_id: id } },
  });
  expect(fetcher.mock.calls.some(([input]) => String(input).includes('/pages/'))).toBe(false);
  fireEvent.click(page);
  const summary = await screen.findByText('Decisions: 1');
  expect(screen.queryByText(markup)).not.toBeInTheDocument();
  const details = summary.closest('details');
  expect(details).not.toBeNull();
  details!.open = true;
  fireEvent(details!, new Event('toggle'));
  expect(await screen.findByText(markup)).toBeInTheDocument();
  expect(document.querySelector('img[src=x]')).toBeNull();
  expect(screen.queryByText(/private-history/)).not.toBeInTheDocument();
});

it('rejects an invalid DLP event identifier and refuses a page with an unrecognized enum', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    const path = String(input);
    if (path.endsWith('/capabilities')) return response({ families: ['dlp'], metadata_only: true });
    if (path.endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [{
      id: token, occurred_at: '2026-01-01T12:00:00Z', channel: 'browser', action: 'block', delivery: '__proto__',
      policy_fingerprint: 'a'.repeat(64), decisions: [],
    }] });
    return response({ ...job(), family: 'dlp', pages: 1 });
  });
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Event identifier (optional)'), { target: { value: 'data:image/png;base64,AAAA' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('Check the DLP filters and enter valid event and device identifiers.');
  expect(fetcher).toHaveBeenCalledTimes(1);
  fireEvent.change(screen.getByLabelText('Event identifier (optional)'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 1' }));
  await screen.findByRole('alert');
  expect(screen.queryByRole('columnheader', { name: 'Policy fingerprint' })).not.toBeInTheDocument();
});

it('offers Discovery and health together under AI inventory and submits exact discovery predicates', async () => {
  vi.spyOn(crypto, 'randomUUID').mockReturnValue(token);
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    const path = String(input);
    if (path.endsWith('/capabilities')) return response({ families: ['audit', 'events', 'health', 'dlp', 'discovery'], metadata_only: true });
    if (options?.method === 'POST') return response({ ...job(), family: 'discovery', pages: 1 }, 202);
    if (path.endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [{
      id: token, occurred_at: '2026-01-01T12:00:00Z', device_id: id, scope: 'guest/linux',
      entity_id: 'process/42', application_id: 'synthetic-app', kind: 'identified',
      evidence: 'private-history-evidence', device_name: 'private-history-device',
    }] });
    throw new Error('Unexpected endpoint');
  });
  const actor = { ...session, permissions: ['discovery.read', 'devices.read', 'policy.manage'] };
  show(actor, 'ai-inventory');
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  const family = await screen.findByLabelText('Data');
  expect(within(family).getAllByRole('option').map(option => (option as HTMLOptionElement).value)).toEqual(['health', 'discovery']);
  fireEvent.change(family, { target: { value: 'discovery' } });
  fireEvent.change(screen.getByLabelText('Entity identifier'), { target: { value: 'data:image/png;base64,AAAA' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('Check the discovery filters and enter valid application, scope, entity and device identifiers.');
  expect(fetcher).toHaveBeenCalledTimes(1);
  for (const [label, value] of [
    ['Application identifier', 'synthetic-app'], ['Scope', 'guest/linux'], ['Entity identifier', 'process/42'],
    ['Event kind', 'identified'], ['Device identifiers (optional, separated by commas)', id],
    ['Literal metadata search (optional)', 'literal_%'],
  ]) fireEvent.change(screen.getByLabelText(label, { exact: true }), { target: { value } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  const page = await screen.findByRole('button', { name: 'Read page 1 of 1' });
  const admission = fetcher.mock.calls.find(([input, options]) => String(input) === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(admission?.[1]?.body))).toMatchObject({ family: 'discovery', include_content: false, include_identity: false,
    filters: { devices: [id], kinds: ['identified'], search: 'literal_%',
      discovery: { application_id: 'synthetic-app', scope: 'guest/linux', entity_id: 'process/42' } },
  });
  expect(fetcher.mock.calls.filter(([input]) => String(input).endsWith('/capabilities'))).toHaveLength(1);
  fireEvent.click(page);
  expect(await screen.findByRole('cell', { name: 'synthetic-app' })).toBeInTheDocument();
  expect(screen.getByRole('cell', { name: 'process/42' })).toBeInTheDocument();
  expect(screen.queryByText(/private-history/)).not.toBeInTheDocument();
});
