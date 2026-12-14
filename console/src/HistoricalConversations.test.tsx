import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';
import { HistoricalConversations, validHistoricalConversationHeader, validHistoricalConversationMembers, validHistoricalConversationDLP } from './HistoricalConversations';
import { historicalDisclosurePath } from './historicalDisclosure';

const id = '00000000-0000-4000-8000-000000000001';
const device = '00000000-0000-4000-8000-000000000002';
const event = '00000000-0000-4000-8000-000000000003';
const at = '2026-01-01T00:00:00Z';
const session = { user: { id: 'conversation-reader' }, organization: { id: 'conversation-org' }, permissions: ['events.read', 'content.read', 'identity.reveal'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const header = { row: 0, key: 'synthetic-thread', device_id: device, source: 'browser', tool: 'synthetic', provider: 'synthetic.invalid', model: '', effort: '', session: '', started_at: at, last_at: at,
  members: 1, events: 1, prompts: 1, responses: 0, navigations: 0, blocked: 0, redirected: 0, dlp_events: 1, has_attachment: false };
const member = { ordinal: 1, id: event, device_id: device, occurred_at: at, kind: 'prompt', source: 'browser', tool: 'synthetic', provider: 'synthetic.invalid', model: '', effort: '', session: '', action: 'observed', characters: 4, has_attachment: false, has_dlp: true };
const dlp = (life = 30000) => ({ id: event, device_id: device, occurred_at: at, dlp_state: 'available', dlp: { fingerprint: 'c'.repeat(64), action: 'observe', delivery: 'unknown', decisions: [] }, dlp_expires_at: new Date(Date.now() + life).toISOString() });
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
const wrap = () => render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalConversations job={id} page={0} items={[header]} content identity /></Context.Provider>);

beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => vi.restoreAllMocks());

it('uses exact header ordinals for lazy disclosures and clears them on privacy change', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    const path = String(input);
    if (path.endsWith('/conversations/0/messages/0')) return response({ items: [member], next: 1, total: 1, has_more: false });
    if (path.endsWith('/conversations/0/members/1/content')) return response({ id: event, device_id: device, occurred_at: at, content_state: 'available', content: { prompt: '<script>private synthetic text</script>', response: null }, content_expires_at: new Date(Date.now() + 30000).toISOString() });
    if (path.endsWith('/conversations/0/members/1/identity')) return response({ id: event, device_id: device, occurred_at: at, identity_state: 'available', identity: { actor_id: '', name: 'Synthetic person', account: '' }, identity_expires_at: new Date(Date.now() + 30000).toISOString() });
    if (path.endsWith('/conversations/0/members/1/dlp')) return response(dlp());
    throw new Error('Unexpected conversation request');
  });
  const stored = vi.spyOn(Storage.prototype, 'setItem');
  wrap();
  expect(fetcher).not.toHaveBeenCalled();
  expect(screen.getByText(device)).toBeInTheDocument();
  expect(screen.getByText('Requests')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Messages: 1' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Open text' }));
  await screen.findByText('<script>private synthetic text</script>');
  expect(document.querySelector('script')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Open identity' }));
  await screen.findByText('Synthetic person');
  expect(screen.queryByText('<script>private synthetic text</script>')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'DLP decisions' }));
  await screen.findByText('This DLP detail is shown temporarily. Reopen it to verify the current state.');
  fireEvent(window, new Event('milvago:privacy-changed'));
  expect(screen.queryByRole('button', { name: 'Open text' })).not.toBeInTheDocument();
  expect(stored).not.toHaveBeenCalled();
  expect(fetcher).toHaveBeenCalledTimes(4);
});

it('prepares the selected family with family-specific content and identity capabilities', async () => {
  const now = new Date().toISOString();
  const job = { id, family: 'conversations', state: 'complete', pages: 1, include_content: true, include_identity: true, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: at, until: now };
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['events', 'conversations'], metadata_only: true, content_families: ['conversations'], identity_families: ['conversations'] });
    if (options?.method === 'POST') return response(job);
    if (String(input).endsWith('/pages/0')) return response({ id, page: 0, pages: 1, items: [header] });
    throw new Error('Unexpected request');
  });
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="conversations" /></Context.Provider>);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.click(await screen.findByLabelText('Allow opening retained text'));
  fireEvent.click(await screen.findByLabelText('Allow opening retained identities'));
  fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'synthetic.invalid' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 1' }));
  await screen.findByRole('button', { name: 'Messages: 1' });
  const submitted = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(submitted?.[1]?.body))).toMatchObject({ family: 'conversations', include_content: true, include_identity: true, filters: { providers: ['synthetic.invalid'] } });
  fireEvent(window, new Event('milvago:privacy-changed'));
  expect(screen.queryByRole('button', { name: 'Messages: 1' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Read page 1 of 1' })).not.toBeInTheDocument();
});

it('validates bounded contiguous pagination and rejects unrelated or unexpected sensitive fields', () => {
  expect(validHistoricalConversationHeader(header)).toBe(true);
  for (const row of [{ ...header, row: 64 }, { ...header, members: 0 }, { ...header, prompts: 2 }, { ...header, prompt: 'private' }, { ...header, members: 'data:image/png' }]) expect(validHistoricalConversationHeader(row)).toBe(false);
  const page = { items: [member], next: 1, total: 1, has_more: false };
  expect(validHistoricalConversationMembers(page, header, 0)).toBe(true);
  for (const value of [{ ...page, next: 0 }, { ...page, has_more: true }, { ...page, items: [{ ...member, ordinal: 2 }] }, { ...page, items: [{ ...member, device_id: id }] }, { ...page, items: [{ ...member, prompt: 'private' }] }, { ...page, items: [member, member] }]) expect(validHistoricalConversationMembers(value, header, 0)).toBe(false);
  const many = { ...header, members: 129, events: 129, prompts: 129 };
  const rows = Array.from({ length: 128 }, (_, i) => ({ ...member, id: `00000000-0000-4000-8000-${(129 - i).toString(16).padStart(12, '0')}`, ordinal: i + 1 }));
  expect(validHistoricalConversationMembers({ items: rows, next: 128, total: 129, has_more: true }, many, 0)).toBe(true);
  expect(validHistoricalConversationMembers({ items: [{ ...member, ordinal: 129 }], next: 129, total: 129, has_more: false }, many, 128)).toBe(true);
});

it('binds DLP details to the selected member and refuses stale or text-bearing responses', () => {
  expect(validHistoricalConversationDLP(dlp(), member)).toBe(true);
  for (const value of [{ ...dlp(), id }, { ...dlp(), occurred_at: '2025-01-01T00:00:00Z' }, dlp(-1), { ...dlp(), prompt: 'private' }, { ...dlp(), dlp: { ...dlp().dlp, content: 'private' } }, { ...dlp(), dlp_state: 'absent' }, { ...dlp(), dlp: { ...dlp().dlp, decisions: 'data:image/png' } }]) expect(validHistoricalConversationDLP(value, member)).toBe(false);
});

it('clears DLP detail at its current deadline', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => response(String(input).endsWith('/messages/0') ? { items: [member], next: 1, total: 1, has_more: false } : dlp(500)));
  wrap();
  fireEvent.click(screen.getByRole('button', { name: 'Messages: 1' }));
  fireEvent.click(await screen.findByRole('button', { name: 'DLP decisions' }));
  const label = 'This DLP detail is shown temporarily. Reopen it to verify the current state.';
  await screen.findByText(label);
  await waitFor(() => expect(screen.queryByText(label)).not.toBeInTheDocument(), { timeout: 2000 });
});

it('rejects malformed disclosure selectors without building an alternative route', () => {
  expect(historicalDisclosurePath(id, 0, device, event, 'content', { row: 0, ordinal: 1 })).toBe(`/api/history/jobs/${id}/pages/0/conversations/0/members/1/content`);
  for (const selection of [{ row: 64, ordinal: 1 }, { row: -1, ordinal: 1 }, { row: 0, ordinal: 0 }, { row: 0, ordinal: 2 ** 40 + 1 }, { row: 0.5, ordinal: 1 }]) expect(historicalDisclosurePath(id, 0, device, event, 'content', selection)).toBeNull();
  expect(historicalDisclosurePath('../other', 0, device, event, 'content')).toBeNull();
});
