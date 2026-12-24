import { Profiler } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ApiError, request } from './api';
import type { Session } from './api';
import { Context, CurrentPresenceNotice, ErrorNotice } from './ui';
import { HistoricalJobs } from './HistoricalJobs';

const session = { user: { id: 'reader' }, organization: { id: 'org' }, permissions: ['policy.manage'], csrf_token: 'synthetic', edition: 'community' } as Session;
const response = (families: string[]) => new Response(JSON.stringify({ families, metadata_only: true, available_from: { inventory: '2026-01-01T00:00:00Z' } }), { headers: { 'Content-Type': 'application/json' } });
beforeEach(() => {
  location.hash = '#applications';
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});
afterEach(() => { vi.restoreAllMocks(); location.hash = ''; });

it('keeps the requested data family when the interactive server requires historical execution', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ error: 'async_required' }), { status: 409, headers: { 'Content-Type': 'application/json' } }));
  for (const [path, family] of [
    ['/api/discovery/inventory?from=2026-01-01', 'inventory'],
    ['/api/detection/candidates', 'inventory'],
    ['/api/shadow/conversations?limit=50', 'conversations'],
    ['/api/shadow/events', 'events'],
    ['/api/shadow/cartography', 'events'],
    ['/api/shadow/export', 'events'],
  ]) {
    await expect(request(path)).rejects.toMatchObject({ status: 409, code: 'async_required', historicalFamily: family });
  }
});

it('discloses the current window and opens an advertised historical inventory without submitting it', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response(['inventory']));
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><CurrentPresenceNotice days={31}/><HistoricalJobs only="ai-inventory"/></Context.Provider>);
  await screen.findByRole('heading', { name: 'Historical requests' });
  const notice = screen.getByText(/Web presence counts cover the last 31 days/).closest('.notice')!;
  fireEvent.click(within(notice as HTMLElement).getByRole('button', { name: 'New historical request' }));
  expect(await screen.findByLabelText('Data')).toHaveValue('inventory');
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls.every(([, options]) => options?.method !== 'POST')).toBe(true);
});

it('honours the inventory shortcut as soon as the advertised workspace is visible', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response(['inventory']));
  let clicked = false;
  const clickAtFirstVisibleCommit = () => {
    if (clicked || !screen.queryByRole('heading', { name: 'Historical requests' })) return;
    clicked = true;
    within(screen.getByRole('status')).getByRole('button', { name: 'New historical request' }).click();
  };
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}>
    <Profiler id="inventory" onRender={clickAtFirstVisibleCommit}>
      <CurrentPresenceNotice days={31}/><HistoricalJobs only="ai-inventory"/>
    </Profiler>
  </Context.Provider>);
  expect(await screen.findByLabelText('Data')).toHaveValue('inventory');
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls.every(([, options]) => options?.method !== 'POST')).toBe(true);
});

it('routes async_required to the historical form instead of retrying the rejected interactive request', async () => {
  const retry = vi.fn();
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response(['inventory']));
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><ErrorNotice error={new ApiError(409, 'async_required', 'raw server text')} retry={retry}/><HistoricalJobs only="ai-inventory"/></Context.Provider>);
  await screen.findByRole('heading', { name: 'Historical requests' });
  const notice = screen.getByRole('alert');
  expect(notice).not.toHaveTextContent('raw server text');
  expect(within(notice).queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
  fireEvent.click(within(notice).getByRole('button', { name: 'New historical request' }));
  expect(await screen.findByLabelText('Data')).toHaveValue('inventory');
  expect(retry).not.toHaveBeenCalled();
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('explains unavailable historical capability without silently opening or submitting a job', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(response([]));
  render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => {} }}><CurrentPresenceNotice days={31}/><HistoricalJobs only="ai-inventory"/></Context.Provider>);
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
  fireEvent.click(screen.getByRole('button', { name: 'New historical request' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('This historical task is unavailable.');
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('withholds invalid windows and historical controls from an aggregate-only reader', () => {
  const aggregate = { ...session, privacy: { aggregate_only: true } };
  const view = render(<Context.Provider value={{ session: aggregate, language: 'en', refreshSession: async () => {} }}><CurrentPresenceNotice days={31}/><CurrentPresenceNotice days={NaN}/><CurrentPresenceNotice days={1095}/><CurrentPresenceNotice days={-1}/></Context.Provider>);
  expect(screen.getAllByText(/Web presence counts cover/)).toHaveLength(1);
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
  view.unmount();
});
