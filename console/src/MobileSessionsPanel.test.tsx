import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { App } from './App';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

it('lists the phones of the account and signs one out after confirmation', async () => {
  localStorage.setItem('milvago.language', 'en');
  window.location.hash = '#profile';
  let phones = [{ id: 'phone-1', name: 'Test phone', created_at: '2026-01-02T10:00:00Z', last_used_at: '2026-01-03T10:00:00Z', expires_at: '2026-01-17T10:00:00Z' }];
  const deleted: string[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === '/api/session') return json({ user: { id: 'user-1', email: 'admin@example.test', display_name: 'Admin' }, organization: { id: 'org-1', name: 'Test', role: 'admin' }, organizations: [], permissions: ['overview.read'], csrf_token: 'csrf', edition: 'community' });
    if (url.startsWith('/api/profile/mobile-sessions')) {
      if (init?.method === 'DELETE') { deleted.push(url); phones = []; return json({ ok: true }); }
      return json({ items: phones });
    }
    if (url === '/api/profile/api-keys') return json({ items: [], content_access_available: false });
    if (url === '/api/profile') return json({ email: 'admin@example.test', display_name: 'Admin', first_name: 'A', last_name: 'B', language: '', identity_type: 'local', mfa_configured: false, mfa_devices: [], editable: { profile: true, email: true, password: true, mfa: true } });
    return json({ error: 'unexpected_request', message: url }, 404);
  });
  render(<App />);
  const user = userEvent.setup();
  expect(await screen.findByText('Test phone')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Revoke' }));
  expect(deleted).toEqual([]);
  await user.click(screen.getByRole('button', { name: 'Confirm revocation' }));
  await waitFor(() => expect(deleted).toEqual(['/api/profile/mobile-sessions/phone-1']));
  await waitFor(() => expect(screen.queryByText('Mobile devices')).not.toBeInTheDocument());
});
