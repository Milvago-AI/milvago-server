import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';
import { emptyHistoricalConversationFilters, historicalConversationFilters, HistoricalConversationFilterControls } from './HistoricalConversationFilters';

const device = '00000000-0000-4000-8000-000000000002';
const id = '00000000-0000-4000-8000-000000000001';
const session = { user: { id: 'filter-reader' }, organization: { id: 'filter-org' }, permissions: ['events.read'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => vi.restoreAllMocks());

it('keeps multiline alternatives and comma-containing expressions as separate typed predicates', () => {
  const draft = { ...emptyHistoricalConversationFilters(), providers: 'alpha.invalid\nalpha.invalid\nbeta.invalid', devices: device,
    kinds: 'prompt\nresponse', tools: '^a{1,3}$\n^b$', models: 'unknown', actions: 'blocked', attachment: 'no', regex: ['tools'] as const };
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, 'literal%', [device], false)).toEqual({ providers: ['alpha.invalid', 'beta.invalid'], devices: [device], kinds: ['prompt', 'response'], search: 'literal%', subjects: [device],
    conversation: { tools: ['^a{1,3}$', '^b$'], models: ['unknown'], actions: ['blocked'], attachment: 'no', regex: ['tools'] } });
  expect(historicalConversationFilters(emptyHistoricalConversationFilters(), '', [], false)).toEqual({});
});

it('requires explicit UUID regex selection and keeps regex text unchanged', () => {
  const draft = { ...emptyHistoricalConversationFilters(), devices: '^[0-9a-f-]{36}$', providers: '^ALPHA[.]INVALID$', regex: ['devices', 'providers'] as const };
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '', [], false)).toEqual({ devices: ['^[0-9a-f-]{36}$'], providers: ['^ALPHA[.]INVALID$'], conversation: { regex: ['devices', 'providers'] } });
  expect(historicalConversationFilters({ ...draft, regex: ['providers'] }, '', [], false)).toBeNull();
  expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), regex: ['models'] }, '', [], false)).toEqual({});
});

it('keeps DLP criteria scalar, independently flagged and joined in the same request', () => {
  const draft = { ...emptyHistoricalConversationFilters(), dlp_rule: '^SYNTHETIC-[ab]$', dlp_mode: 'active', dlp_consequence: 'block', dlp_outcome: '^OBSERVED$', regex: ['dlp_rule', 'dlp_outcome'] as const };
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '', [], false)).toEqual({ conversation: {
    dlp_rule: '^SYNTHETIC-[ab]$', dlp_mode: 'active', dlp_consequence: 'block', dlp_outcome: '^OBSERVED$', regex: ['dlp_rule', 'dlp_outcome'],
  } });
  for (const bad of [{ dlp_rule: ['synthetic-a'] }, { dlp_rule: { image: 'data:image/png' } }, { dlp_rule: 'data:image/png' },
    { dlp_mode: 'ACTIVE' }, { dlp_consequence: 'made-up' }, { dlp_outcome: 'image' }, { dlp_rule: 'a\nb' }, { dlp_rule: 'é'.repeat(51) }]) {
    expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), ...bad } as never, '', [], false)).toBeNull();
  }
});

it('keeps actor buckets typed without enabling protected identity access', () => {
  const draft = { ...emptyHistoricalConversationFilters(), actors: `unknown\nos:${'a'.repeat(64)}\n${device}` };
  expect(historicalConversationFilters(draft, '', [], false)).toEqual({ conversation: { actors: ['unknown', `os:${'a'.repeat(64)}`, device] } });
  expect(historicalConversationFilters({ ...draft, actors: '^os:|^unknown$', regex: ['actors'] }, '', [], false)).toEqual({ conversation: { actors: ['^os:|^unknown$'], regex: ['actors'] } });
  for (const actors of ['data:image/png', 'os:bad', 'unknown\t', { image: 'data:image/png' }, ['unknown']]) {
    expect(historicalConversationFilters({ ...draft, actors } as never, '', [], false)).toBeNull();
  }
});

it('shows pseudonymous actor controls for the metadata view', () => {
  const value = { session, language: 'en' as const, refreshSession: async () => {} };
  render(<Context.Provider value={value}><HistoricalConversationFilterControls draft={emptyHistoricalConversationFilters()} change={() => {}} disabled={false} sensitivity={false} /></Context.Provider>);
  expect(screen.getByLabelText('Actor attribution')).toBeInTheDocument();
});

it('submits metadata actor criteria and retains them when protected identity access is toggled', async () => {
  const now = new Date().toISOString();
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['conversations'], metadata_only: true, identity_families: ['conversations'] });
    if (options?.method === 'POST') return response({ id, family: 'conversations', state: 'complete', pages: 0, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: now, until: now, include_identity: false });
    throw new Error('Unexpected request');
  });
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="conversations" /></Context.Provider>);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Actor attribution'), { target: { value: '^os:|^unknown$' } });
  fireEvent.click(screen.getByLabelText('Actor attribution: Regular expression'));
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('No currently accessible results on this page.');
  const call = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({ include_identity: false, filters: { conversation: { actors: ['^os:|^unknown$'], regex: ['actors'] } } });
  fireEvent.click(screen.getByRole('button', { name: 'New historical request' }));
  fireEvent.click(await screen.findByLabelText('Allow opening retained identities'));
  fireEvent.click(screen.getByLabelText('Allow opening retained identities'));
  expect(screen.getByLabelText('Actor attribution')).toHaveValue('^os:|^unknown$');
  expect(screen.getByLabelText('Actor attribution: Regular expression')).toBeChecked();
});

it('rejects mistyped, control-bearing, oversized and unknown filter values before making a request', () => {
  for (const changes of [{ tools: { image: 'data:image/png' } }, { tools: 'x\t' }, { tools: 'é'.repeat(101) }, { providers: 'x'.repeat(65537) },
    { attachment: 'image/png' }, { regex: ['tools', 'tools'] }, { regex: ['actor_id'] }, { models: Array(21).fill(0).map((_, i) => `m${i}`).join('\n') }]) {
    expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), ...changes } as never, '', [], false)).toBeNull();
  }
  expect(historicalConversationFilters(emptyHistoricalConversationFilters(), '', [{ image: 'data:image/png' }] as never, false)).toBeNull();
});

it('keeps sensitivity unavailable in Community for literal and regex filters', () => {
  const draft = { ...emptyHistoricalConversationFilters(), sensitivity: '^SENS.*$', regex: ['sensitivity'] as const };
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '', [], false)).toBeNull();
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '', [], true)).toEqual({ conversation: { sensitivity: ['^SENS.*$'], regex: ['sensitivity'] } });
  const { rerender } = render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalConversationFilterControls draft={emptyHistoricalConversationFilters()} change={() => {}} disabled={false} sensitivity={false} /></Context.Provider>);
  expect(screen.queryByLabelText('Sensitivity')).not.toBeInTheDocument();
  rerender(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalConversationFilterControls draft={emptyHistoricalConversationFilters()} change={() => {}} disabled={false} sensitivity /></Context.Provider>);
  expect(screen.getByLabelText('Sensitivity')).toBeInTheDocument();
});

it('submits metadata expressions with their flags through the real historical workspace', async () => {
  const now = new Date().toISOString();
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['conversations'], metadata_only: true });
    if (options?.method === 'POST') return response({ id, family: 'conversations', state: 'complete', pages: 0, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: now, until: now });
    throw new Error('Unexpected request');
  });
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="conversations" /></Context.Provider>);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Provider'), { target: { value: '^ALPHA[.]INVALID$' } });
  fireEvent.click(screen.getByLabelText('Provider: Regular expression'));
  fireEvent.change(screen.getByLabelText('Device identifier'), { target: { value: device } });
  fireEvent.change(screen.getByLabelText('Device name or alias'), { target: { value: '^Synthetic-node-[0-9]{1,4}$' } });
  fireEvent.click(screen.getByLabelText('Device name or alias: Regular expression'));
  fireEvent.change(screen.getByLabelText('Tool'), { target: { value: 'synthetic%\nsynthetic-other' } });
  fireEvent.change(screen.getByLabelText('Model'), { target: { value: 'unknown' } });
  fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'blocked' } });
  fireEvent.change(screen.getByLabelText('Attachments'), { target: { value: 'no' } });
  fireEvent.change(screen.getByLabelText('DLP rule identifier'), { target: { value: '^synthetic-a$' } });
  fireEvent.click(screen.getByLabelText('DLP rule identifier: Regular expression'));
  fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'active' } });
  fireEvent.change(screen.getByLabelText('Consequence'), { target: { value: 'block' } });
  fireEvent.change(screen.getByLabelText('DLP outcome'), { target: { value: 'observed' } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('No currently accessible results on this page.');
  const call = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({ family: 'conversations', filters: { providers: ['^ALPHA[.]INVALID$'], devices: [device],
    conversation: { device_names: ['^Synthetic-node-[0-9]{1,4}$'], tools: ['synthetic%', 'synthetic-other'], models: ['unknown'], actions: ['blocked'], attachment: 'no',
      dlp_rule: '^synthetic-a$', dlp_mode: 'active', dlp_consequence: 'block', dlp_outcome: 'observed', regex: ['providers', 'device_names', 'dlp_rule'] } } });
});

it('clears advanced filter drafts when privacy changes', async () => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(response({ families: ['conversations'], metadata_only: true }));
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="conversations" /></Context.Provider>);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Tool'), { target: { value: 'synthetic-sensitive-selection' } });
  fireEvent.change(screen.getByLabelText('Device name or alias'), { target: { value: 'Synthetic-sensitive-device' } });
  fireEvent(window, new Event('milvago:privacy-changed'));
  expect(screen.queryByLabelText('Tool')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'New historical request' }));
  expect(await screen.findByLabelText('Tool')).toHaveValue('');
  expect(screen.getByLabelText('Device name or alias')).toHaveValue('');
});

it('keeps displayed device names and aliases as bounded literal or explicit regex selections', () => {
  expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), device_names: 'Synthetic A\nDevice B\nSynthetic A' }, '', [], false))
    .toEqual({ conversation: { device_names: ['Synthetic A', 'Device B'] } });
  expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), device_names: '^node-[0-9]{1,4}$', regex: ['device_names'] }, '', [], false))
    .toEqual({ conversation: { device_names: ['^node-[0-9]{1,4}$'], regex: ['device_names'] } });
  for (const value of [{ image: 'data:image/png' }, 'x\t', 'é'.repeat(101), Array(21).fill(0).map((_, i) => `node${i}`).join('\n')]) {
    expect(historicalConversationFilters({ ...emptyHistoricalConversationFilters(), device_names: value } as never, '', [], false)).toBeNull();
  }
});

it('keeps a global expression scalar and explicitly selected without opening identities', () => {
  const draft = { ...emptyHistoricalConversationFilters(), regex: ['query'] as const };
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '^synthetic-(tool|node)$', [], false))
    .toEqual({ search: '^synthetic-(tool|node)$', conversation: { regex: ['query'] } });
  expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, '', [], false)).toEqual({});
  for (const search of [{ image: 'data:image/png' }, ['pattern'], 'x\t', 'é'.repeat(51), 'x'.repeat(101)]) {
    expect(historicalConversationFilters({ ...draft, regex: [...draft.regex] }, search as never, [], false)).toBeNull();
  }
  expect(historicalConversationFilters({ ...draft, regex: ['query', 'query'] }, '^x$', [], false)).toBeNull();
});

it('submits the global checkbox and search value through the historical conversation workspace', async () => {
  const now = new Date().toISOString();
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['conversations'], metadata_only: true });
    if (options?.method === 'POST') return response({ id, family: 'conversations', state: 'complete', pages: 0, created_at: now, expires_at: new Date(Date.now() + 86400000).toISOString(), from: now, until: now });
    throw new Error('Unexpected request');
  });
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="conversations" /></Context.Provider>);
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('Metadata search'), { target: { value: '^synthetic-(tool|node)$' } });
  fireEvent.click(screen.getByLabelText('Metadata search: Regular expression'));
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('No currently accessible results on this page.');
  const call = fetcher.mock.calls.find(([path, options]) => path === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({ include_identity: false, filters: { search: '^synthetic-(tool|node)$', conversation: { regex: ['query'] } } });
});
