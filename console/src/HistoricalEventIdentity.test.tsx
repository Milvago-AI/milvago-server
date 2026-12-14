import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';
import { HistoricalEventIdentity, validHistoricalIdentity } from './HistoricalEventIdentity';

const id = '00000000-0000-4000-8000-000000000001';
const device = '00000000-0000-4000-8000-000000000002';
const event = '00000000-0000-4000-8000-000000000003';
const subject = '00000000-0000-4000-8000-000000000004';
const session = { user: { id: 'synthetic-reader' }, organization: { id: 'synthetic-org' }, permissions: ['events.read', 'identity.reveal'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
const identity = (life = 30000) => ({ id: event, device_id: device, occurred_at: '2026-01-01T00:00:00Z', identity_state: 'available', identity: { actor_id: subject, name: '<script>synthetic person</script>', account: 'synthetic account' }, identity_expires_at: new Date(Date.now() + life).toISOString() });
const wrap = (child: ReactNode) => render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}>{child}</Context.Provider>);
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => vi.restoreAllMocks());

it('prepares a person-filtered job and opens one identity on demand', async () => {
  const now = new Date().toISOString();
  const job = { id, family: 'events', state: 'complete', pages: 1, include_identity: true, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: '2026-01-01T00:00:00Z', until: now };
  const store = vi.spyOn(Storage.prototype, 'setItem');
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events'], metadata_only: true, identity_families: ['events'] });
    if (options?.method === 'POST') return response(job);
    if (String(input).endsWith(`/identity/${device}/${event}`)) return response(identity());
    if (String(input).endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [{ id: event, device_id: device, occurred_at: now, kind: 'prompt', provider: 'synthetic.invalid' }] });
    throw new Error('Unexpected request');
  });
  wrap(<HistoricalJobs only="events" />);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.click(await screen.findByLabelText('Allow opening retained identities'));
  fireEvent.change(screen.getByLabelText('Person identifiers (optional)', { exact: false }), { target: { value: subject } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 1' }));
  expect(fetcher.mock.calls.filter(([path]) => String(path).includes('/identity/'))).toHaveLength(0);
  fireEvent.click(await screen.findByRole('button', { name: 'Open identity' }));
  await screen.findByText('<script>synthetic person</script>');
  expect(document.querySelector('script')).toBeNull();
  const submitted = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(submitted?.[1]?.body))).toMatchObject({ include_identity: true, filters: { subjects: [subject] } });
  expect(store).not.toHaveBeenCalled();
});

it('removes displayed identity after its deadline and when focus leaves', async () => {
  const close = vi.fn();
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => response(identity(300)));
  wrap(<HistoricalEventIdentity job={id} page={0} device={device} event={event} close={close} />);
  await screen.findByText('synthetic account');
  await waitFor(() => expect(close).toHaveBeenCalled(), { timeout: 2000 });
  expect(screen.queryByText('synthetic account')).not.toBeInTheDocument();
});

it('clears the identity immediately on privacy change', async () => {
  const close = vi.fn();
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => response(identity()));
  wrap(<HistoricalEventIdentity job={id} page={0} device={device} event={event} close={close} />);
  await screen.findByText('synthetic account');
  fireEvent(window, new Event('milvago:privacy-changed'));
  expect(close).toHaveBeenCalledOnce();
  expect(screen.queryByText('synthetic account')).not.toBeInTheDocument();
});

it('rejects malformed, foreign, expired, oversized or unexpected identity fields', () => {
  const good = identity();
  expect(validHistoricalIdentity(good, device, event)).toBe(true);
  for (const row of [
    { ...good, id }, { ...good, device_id: id }, { ...good, identity_expires_at: 'invalid' },
    { ...good, identity_expires_at: '2020-01-01T00:00:00Z' }, { ...good, identity_state: 'identity' },
    { ...good, secret: 'unexpected' }, { ...good, identity: { ...good.identity, name: {} } },
    { ...good, identity: { ...good.identity, name: 'x'.repeat(4097) } },
    { ...good, identity: { ...good.identity, token: 'unexpected' } },
  ]) expect(validHistoricalIdentity(row, device, event)).toBe(false);
});
