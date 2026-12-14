import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { Session } from './api';
import { Context } from './ui';
import { InventorySearch } from './InventorySearch';
import { DiscoveryPage } from './DiscoveryPage';

const session = { user: { id: 'synthetic-reader' }, organization: { id: 'synthetic-org', role: 'admin' }, permissions: ['discovery.read', 'devices.read', 'policy.manage'], edition: 'community' } as Session;
const message = 'Preparing inventory. Results will appear automatically.';
function response(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
}
function show(legacy = false) {
  history.replaceState(null, '', '#applications');
  return render(<Context.Provider value={{ session, language: 'en', refreshSession: async () => undefined }}>{legacy ? <DiscoveryPage/> : <InventorySearch select={vi.fn()}/>}</Context.Provider>);
}
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it.each([false, true])('shows preparation and retries without inventing an empty result (legacy=%s)', async legacy => {
  let reads = 0;
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
    if (String(input) === '/api/detection/catalog') return response({ content: { providers: [] } });
    if (++reads === 1) return response({ preparing: true, retry_after_ms: 2000 }, 202);
    return response(legacy
      ? { items: [], platforms: [{ provider: 'Synthetic platform', visits: 2, devices: 1, accounts: 1, last_seen: '2026-11-01T00:00:00Z' }] }
      : { items: [{ family: 'platform', id: 'synthetic.example.invalid', name: 'Synthetic platform', vendor: '', type: 'web', devices: 1, observations: 2, states: ['presence'], status: '', last_seen: '2026-11-01T00:00:00Z' }], total: 1, next_cursor: '' });
  });
  show(legacy);
  expect(await screen.findByText(message)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.queryByText('0 results')).not.toBeInTheDocument();
  expect(await screen.findByText('Synthetic platform', {}, { timeout: 4000 })).toBeInTheDocument();
  expect(reads).toBe(2);
  expect(screen.queryByText(message)).not.toBeInTheDocument();
});

it('cancels a pending preparation retry when leaving the inventory', async () => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => response({ preparing: true, retry_after_ms: 2000 }, 202));
  const view = show();
  await screen.findByText(message);
  view.unmount();
  await new Promise(resolve => setTimeout(resolve, 2150));
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it.each([0, -1, 500, 1e30, '2000', { delay: 2000 }])('contains malformed retry values (%s)', async delay => {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => response({ preparing: true, retry_after_ms: delay }, 202));
  show();
  await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
  expect(screen.queryByText(message)).not.toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledTimes(1);
});
