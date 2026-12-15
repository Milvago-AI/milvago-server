import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';
import { HistoricalError, HistoricalEventContent, validHistoricalContent } from './HistoricalEventContent';

const id = '00000000-0000-4000-8000-000000000001';
const device = '00000000-0000-4000-8000-000000000002';
const event = '00000000-0000-4000-8000-000000000003';
const session = { user: { id: 'content-reader' }, organization: { id: 'content-org' }, permissions: ['events.read', 'content.read'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
const content = (text = '<script>synthetic text</script>', life = 30000) => ({ id: event, device_id: device, occurred_at: '2026-01-01T00:00:00Z', content_state: 'available', content: { prompt: text, response: null }, content_expires_at: new Date(Date.now() + life).toISOString() });
const wrap = (child: ReactNode, refresh = async () => {}) => render(<Context.Provider value={{ session, language: 'en', refreshSession: refresh }}>{child}</Context.Provider>);

beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => vi.restoreAllMocks());

it('prepares a content-enabled job and opens only the selected retained event', async () => {
  const now = new Date().toISOString();
  const job = { id, family: 'events', state: 'complete', pages: 1, include_content: true, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: '2026-01-01T00:00:00Z', until: now };
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events'], metadata_only: true, content_families: ['events'] });
    if (options?.method === 'POST') return response(job);
    if (String(input).endsWith(`/content/${device}/${event}`)) return response(content());
    if (String(input).endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [{ id: event, device_id: device, occurred_at: now, kind: 'prompt', provider: 'synthetic.invalid' }] });
    throw new Error('Unexpected request');
  });
  wrap(<HistoricalJobs only="events" />);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.click(await screen.findByLabelText('Allow opening retained text'));
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 1' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Open text' }));
  await screen.findByText('<script>synthetic text</script>');
  expect(document.querySelector('script')).toBeNull();
  const submitted = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(submitted?.[1]?.body))).toMatchObject({ include_content: true, include_identity: false });
  expect(fetcher.mock.calls.filter(([path]) => String(path).includes('/content/'))).toHaveLength(1);
});

it('clears visible content at its supplied deadline', async () => {
  const close = vi.fn();
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => response(content('temporary retained text', 1000)));
  wrap(<HistoricalEventContent job={id} page={0} device={device} event={event} close={close} />);
  await screen.findByText('temporary retained text');
  await waitFor(() => expect(close).toHaveBeenCalled(), { timeout: 2500 });
  expect(screen.queryByText('temporary retained text')).not.toBeInTheDocument();
});

it('rejects foreign, malformed, expired, oversized and identity-bearing responses', () => {
  const valid = content();
  expect(validHistoricalContent(valid, device, event)).toBe(true);
  for (const row of [
    { ...valid, id }, { ...valid, device_id: id }, { ...valid, content: { prompt: {}, response: null } },
    { ...valid, content: { prompt: 'x'.repeat(32769), response: null } },
    { ...valid, content: { prompt: 'a', response: 'b' } },
    { ...valid, content_expires_at: '2020-01-01T00:00:00Z' },
    { ...valid, email: 'private@example.invalid' }, { ...valid, content_state: 'identity' },
  ]) expect(validHistoricalContent(row, device, event)).toBe(false);
});

it('offers MFA verification without persisting the private request', async () => {
  const store = vi.spyOn(Storage.prototype, 'setItem');
  const refresh = vi.fn(async () => {});
  wrap(<HistoricalError error={new ApiError(403, 'fresh_mfa_required', 'Synthetic verification demand')} />, refresh);
  const link = screen.getByRole('link', { name: 'Verify in a new tab' });
  expect(link).toHaveAttribute('href', '/auth/login?mfa=1&lang=en');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  fireEvent.click(screen.getByRole('button', { name: 'Refresh session' }));
  await waitFor(() => expect(refresh).toHaveBeenCalledOnce());
  expect(store).not.toHaveBeenCalled();
});

it('preserves a text-free verification notice when the verification tab opens', async () => {
  const close = vi.fn();
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ error: 'fresh_mfa_required', message: 'Verify again.' }), { status: 403, headers: { 'Content-Type': 'application/json' } }));
  wrap(<HistoricalEventContent job={id} page={0} device={device} event={event} close={close} />);
  await screen.findByRole('link', { name: 'Verify in a new tab' });
  fireEvent(window, new Event('blur'));
  expect(close).not.toHaveBeenCalled();
  expect(screen.getByRole('button', { name: 'Refresh session' })).toBeInTheDocument();
});
