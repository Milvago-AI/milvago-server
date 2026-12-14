import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { App } from './App';
import type { Session } from './api';
import { browser, resumeSecondFactor } from './secondFactor';

const generation = '11111111-1111-4111-8111-111111111111';
const member = { id: 'member-2', email: 'member@example.org', display_name: 'Membre de test', role: 'viewer', organization_id: 'org-1', organization_name: 'Organisation de test', membership_generation: generation };
const session: Session = { user: { id: 'user-1', email: 'admin@example.org', display_name: 'Administrateur' }, organization: { id: 'org-1', name: 'Organisation de test', role: 'owner' }, organizations: [{ id: 'org-1', name: 'Organisation de test', role: 'owner' }], permissions: ['members.read', 'members.manage', 'roles.manage'], csrf_token: 'session-csrf', edition: 'community' };
function reply(body: unknown, status = 200) { return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }); }
function serve(handler: (url: string, init?: RequestInit) => Response | undefined) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === '/api/session') return reply(session);
    return handler(url, init) ?? reply({ error: 'unexpected_request' }, 404);
  });
}
beforeEach(() => {
  vi.unstubAllGlobals(); vi.restoreAllMocks(); sessionStorage.clear(); localStorage.clear(); window.location.hash = '#members';
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value() { this.setAttribute('open', ''); } });
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value() { this.removeAttribute('open'); } });
});

it.each([
  ['membership_changed', 409, 'L’accès de ce membre a changé. Actualisez la liste et réessayez.'],
  ['recovery_journal_unavailable', 503, 'Le changement n’a pas pu être confirmé. Réessayez dans quelques instants.'],
])('keeps the exact incarnation and does not report success for %s', async (error, status, message) => {
  const fetcher = serve((url, init) => {
    if (url === '/api/members/member-2' && init?.method === 'DELETE') return reply({ error, message: 'Untranslated synthetic detail.' }, status as number);
    if (url === '/api/members') return reply({ items: [member] });
  });
  render(<App />); const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Retirer l’accès' }));
  expect(fetcher.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
  for (let attempt = 0; attempt < 2; attempt++) {
    await user.click(screen.getByRole('button', { name: 'Confirmer le retrait' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Confirmer le retrait' })).toBeEnabled());
  }
  const changes = fetcher.mock.calls.filter(([, init]) => init?.method === 'DELETE');
  expect(changes).toHaveLength(2);
  for (const [, init] of changes) expect(init).toMatchObject({ body: JSON.stringify({ generation }), headers: expect.objectContaining({ 'X-CSRF-Token': 'session-csrf' }) });
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.queryByText('Accès retiré.')).not.toBeInTheDocument();
});

it('preserves the member incarnation through a confirmed second-factor retry', async () => {
  const navigate = vi.spyOn(browser, 'navigate').mockImplementation(() => {});
  let verified = false;
  const fetcher = serve((url, init) => {
    if (url === '/api/members/member-2' && init?.method === 'DELETE') return verified ? reply({ id: member.id, role: '' }) : reply({ error: 'fresh_mfa_required' }, 403);
    if (url === '/api/members') return reply({ items: [member] });
  });
  render(<App />); const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Retirer l’accès' }));
  await user.click(screen.getByRole('button', { name: 'Confirmer le retrait' }));
  const confirmation = await screen.findByRole('dialog', { name: 'Vérifier le second facteur' });
  expect(navigate).not.toHaveBeenCalled();
  await user.click(within(confirmation).getByRole('button', { name: 'Continuer vers la vérification' }));
  expect(JSON.parse(sessionStorage.getItem('milvago.second-factor-retry')!)).toMatchObject({ path: '/api/members/member-2', method: 'DELETE', body: { generation } });
  verified = true;
  expect(await resumeSecondFactor('new-csrf', { org: session.organization.id, user: session.user.id })).toBe('resumed');
  expect(fetcher).toHaveBeenLastCalledWith('/api/members/member-2', expect.objectContaining({ method: 'DELETE', body: JSON.stringify({ generation }), headers: expect.objectContaining({ 'X-CSRF-Token': 'new-csrf' }) }));
});

it('uses the role-holder incarnation when removing access from the role dialog', async () => {
  window.location.hash = '#roles'; let removed = false;
  const fetcher = serve((url, init) => {
    if (url === '/api/roles') return reply({ items: [{ name: 'viewer', permissions: [], builtin: true }, { name: 'support', permissions: [], builtin: false }], catalog: [] });
    if (url === '/api/roles/support' && init?.method === 'DELETE') return reply({ error: 'role_in_use' }, 409);
    if (url === '/api/roles/support/members') return reply({ items: removed ? [] : [member], total: removed ? 0 : 1 });
    if (url === '/api/members/member-2' && init?.method === 'DELETE') { removed = true; return reply({ id: member.id, role: '' }); }
  });
  render(<App />); const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Supprimer' }));
  const dialog = await screen.findByRole('dialog');
  await user.click(await within(dialog).findByRole('button', { name: 'Retirer l’accès' }));
  await waitFor(() => expect(within(dialog).getByRole('button', { name: /Supprimer le rôle/ })).toBeEnabled());
  expect(fetcher).toHaveBeenCalledWith('/api/members/member-2', expect.objectContaining({ method: 'DELETE', body: JSON.stringify({ generation }) }));
});
