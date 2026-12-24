import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { HistoricalJobs } from './HistoricalJobs';
import { historicalInventoryFilters, validHistoricalInventoryRow } from './HistoricalInventory';

const id = '00000000-0000-4000-8000-000000000001';
const actor = { user: { id: 'inventory-reader' }, organization: { id: 'inventory-org' }, permissions: ['policy.manage', 'discovery.read', 'devices.read'], csrf_token: 'synthetic-csrf', edition: 'community' } as Session;
const yesterday = () => new Date(Date.now() - 86400000).toISOString().slice(0, 10);
const today = () => new Date().toISOString().slice(0, 10);
const available = () => new Date(Date.now() - 7 * 86400000).toISOString();
const job = () => ({ id, family: 'inventory', state: 'complete', pages: 2, created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 86400000).toISOString(), from: `${yesterday()}T00:00:00Z`, until: `${today()}T00:00:00Z` });
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
function show() { return render(<Context.Provider value={{ session: actor, language: 'en', refreshSession: async () => {} }}><HistoricalJobs only="ai-inventory" /></Context.Provider>); }
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => vi.restoreAllMocks());

it('prepares inventory metadata and renders the two result types without interpreting markup', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, options) => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['health', 'inventory'], metadata_only: true, available_from: { inventory: available() } });
    if (options?.method === 'POST') return response(job());
    if (String(input).endsWith('/pages/0')) return response({ id, page: 0, pages: 2, items: [{ type: 'web', provider: '<img src=x onerror=alert(1)>', devices: 2, visits: 5, blocked: 1, first_at: `${yesterday()}T01:00:00Z`, last_at: `${yesterday()}T02:00:00Z` }] });
    if (String(input).endsWith('/pages/1')) return response({ id, page: 1, pages: 2, items: [{ type: 'native', application: 'synthetic-app', devices: 1, instances: 3, states: ['executed'], first_at: `${yesterday()}T01:00:00Z`, last_at: `${yesterday()}T02:00:00Z` }] });
    throw new Error('Unexpected request');
  });
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  expect(await screen.findByLabelText('Data')).toHaveValue('inventory');
  expect(screen.queryByLabelText('Literal metadata search (optional)')).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText('Device identifiers (optional, separated by commas)'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByRole('button', { name: 'Read page 1 of 2' });
  const request = fetcher.mock.calls.find(([path, options]) => String(path) === '/api/history/jobs' && options?.method === 'POST');
  expect(JSON.parse(String(request?.[1]?.body))).toMatchObject({ family: 'inventory', filters: { devices: [id] }, include_identity: false, include_content: false });
  fireEvent.click(screen.getByRole('button', { name: 'Read page 1 of 2' }));
  await screen.findByText('<img src=x onerror=alert(1)>');
  expect(document.querySelector('img[src=x]')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  await screen.findByText('synthetic-app');
  expect(screen.getByText('Execution observed')).toBeInTheDocument();
  expect(screen.queryByText('<img src=x onerror=alert(1)>')).not.toBeInTheDocument();
});

it('rejects an interval before available history before submitting', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response({ families: ['inventory'], metadata_only: true, available_from: { inventory: `${yesterday()}T12:00:00Z` } }));
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New historical request' }));
  fireEvent.change(await screen.findByLabelText('From (UTC, included)'), { target: { value: `${yesterday()}T00:00:00` } });
  fireEvent.click(screen.getByRole('button', { name: 'Prepare results' }));
  await screen.findByText('Choose a start at or after the available history.');
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('refuses unsafe counts, unknown states, reversed times and extra identity fields', () => {
  const row = { type: 'native', application: 'synthetic', devices: 2, instances: 3, states: ['indication'], first_at: '2026-01-01T00:00:00Z', last_at: '2026-01-02T00:00:00Z' };
  expect(validHistoricalInventoryRow(row)).toBe(true);
  for (const bad of [{ ...row, instances: Number.MAX_SAFE_INTEGER + 1 }, { ...row, devices: 4 }, { ...row, states: ['image/png'] }, { ...row, first_at: row.last_at, last_at: row.first_at }, { ...row, email: 'synthetic@example.invalid' }, 'data:image/png', null]) expect(validHistoricalInventoryRow(bad)).toBe(false);
  expect(historicalInventoryFilters(['synthetic.invalid'], [id])).toEqual({ providers: ['synthetic.invalid'], devices: [id] });
  expect(historicalInventoryFilters(['bad\nprovider'], [])).toBeNull();
  expect(historicalInventoryFilters([], ['data:image/png'])).toBeNull();
});

it('does not render a malformed result page', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input).endsWith('/capabilities')) return response({ families: ['inventory'], metadata_only: true, available_from: { inventory: available() } });
    if (String(input).includes('/pages/')) return response({ id, page: 0, pages: 2, items: [{ type: 'native', application: 'hidden-result', states: 'executed' }] });
    return response(job());
  });
  show();
  await screen.findByRole('button', { name: 'New historical request' });
  fireEvent.change(screen.getByLabelText('Request identifier'), { target: { value: id } });
  fireEvent.click(screen.getByRole('button', { name: 'Open request' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Read page 1 of 2' }));
  await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
  expect(screen.queryByText('hidden-result')).not.toBeInTheDocument();
});
