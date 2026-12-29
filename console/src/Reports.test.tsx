import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addWeeks, change, summarize, trendOf } from './reportModel';
import type { ReportTotal, WeeklyReport } from './reportModel';
import { ReportsPage } from './ReportsPage';
import { Context } from './ui';
import type { Session } from './api';

const total = (provider: string, prompts: number, extra: Partial<ReportTotal> = {}): ReportTotal => ({ provider, prompts, responses: prompts, blocked: 0, sensitive: 0, ...extra });
const week = (week_start: string, services?: ReportTotal[], report: Partial<WeeklyReport['report']> = {}): WeeklyReport => ({ week_start, k: 5, report: { services, breakdown: 'groups', service_members: [], services_withheld: false, ...report } });
const LAST = '2026-12-21', BEFORE = '2026-12-14';

describe('weekly report figures', () => {
  it('has nothing to say without a detailed week', () => {
    expect(summarize([], 1)).toBeUndefined();
    expect(summarize([week(LAST)], 1)).toBeUndefined();
    expect(trendOf([])).toEqual([]);
  });

  it('compares a week with the one before, and never divides by zero', () => {
    const summary = summarize([week(LAST, [total('a.test', 120), total('b.test', 0)]), week(BEFORE, [total('a.test', 100)])], 1)!;
    expect(summary).toMatchObject({ from: LAST, to: '2026-12-27', comparable: true, requests: 120, requestsBefore: 100, visited: 1 });
    expect(change(120, 100)).toBe(20);
    expect(change(5, 0)).toBeUndefined();
    expect(change(5, undefined)).toBeUndefined();
  });

  it('refuses to compare across a missing or an older week', () => {
    for (const previous of [[], [week(BEFORE)], [week(addWeeks(LAST, -2), [total('a.test', 10)])]]) {
      const summary = summarize([week(LAST, [total('a.test', 500)]), ...previous], 1)!;
      expect(summary.comparable).toBe(false);
      // Unknown is not new: a service cannot appear when nothing is known of the week before.
      expect(summary.highlights).toEqual([]);
      expect(summary.services[0].previous).toBeUndefined();
    }
  });

  it('adds up four weeks and names the ones without a report', () => {
    const items = [0, -1, -3].map(back => week(addWeeks(LAST, back), [total('a.test', 10)]));
    const summary = summarize(items, 4)!;
    expect(summary).toMatchObject({ from: '2026-11-30', requests: 30, missing: ['2026-12-07'], comparable: false });
    const full = Array.from({ length: 8 }, (_, back) => week(addWeeks(LAST, -back), [total('a.test', back < 4 ? 30 : 10)]));
    expect(summarize(full, 4)).toMatchObject({ comparable: true, requests: 120, requestsBefore: 40 });
  });

  it('keeps a withheld count apart from zero', () => {
    const summary = summarize([week(LAST, [total('a.test', 200, { blocked: null, sensitive: 3 }), total('b.test', 100, { blocked: 7, sensitive: null })])], 1)!;
    expect(summary.blocked).toEqual({ value: 7, partial: true });
    expect(summary.sensitive).toEqual({ value: 3, partial: true });
  });

  it('points at five things at most, the unexpected first, and ignores noise', () => {
    const now = [total('new.test', 40), total('rise.test', 400), total('blocked.test', 300, { blocked: 60 }), total('sensitive.test', 200, { sensitive: 50 }), total('noise.test', 9), total('unknown.test', 300, { blocked: 90 })];
    const before = [total('rise.test', 300), total('blocked.test', 300, { blocked: 30 }), total('sensitive.test', 200), total('noise.test', 3), total('unknown.test', 300, { blocked: null })];
    expect(summarize([week(LAST, now), week(BEFORE, before)], 1)!.highlights.map(item => `${item.kind} ${item.provider}`)).toEqual(['new new.test', 'rise rise.test', 'blocked blocked.test', 'sensitive sensitive.test']);
    const many = Array.from({ length: 9 }, (_, index) => total(`s${index}.test`, 100 + index));
    expect(summarize([week(LAST, many), week(BEFORE, [])], 1)!.highlights).toHaveLength(5);
  });

  it('shows the gaps of the trend, but nothing before the first report', () => {
    const items = [week(LAST, [total('a.test', 5)]), week('2026-12-07'), week('2026-11-30', [total('a.test', 2)])];
    expect(trendOf(items).map(item => `${item.week} ${item.state} ${item.prompts}`)).toEqual(['2026-11-30 measured 2', '2026-12-07 older 0', '2026-12-14 missing 0', '2026-12-21 measured 5']);
    expect(trendOf(Array.from({ length: 53 }, (_, back) => week(addWeeks(LAST, -back), [])))).toHaveLength(12);
  });

  it('survives values a server should never send', () => {
    const forged = [{ provider: 'a.test', prompts: 'x', responses: -1, blocked: Number.NaN, sensitive: undefined }] as unknown as ReportTotal[];
    expect(summarize([week(LAST, forged)], 1)).toMatchObject({ requests: 0, blocked: { value: 0, partial: false } });
  });
});

const session = { user: { id: 'u', email: 'reader@example.org', display_name: 'Synthetic reader' }, organization: { id: 'o', name: 'Synthetic organization', role: 'viewer' }, organizations: [], permissions: ['reports.aggregate', 'reports.export', 'cartography.read'], csrf_token: 'x', edition: 'commercial', access_version: 2 } as unknown as Session;
function show(body: unknown, current: Partial<Session> = {}) {
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } }));
  render(<Context.Provider value={{ session: { ...session, ...current }, language: 'en', refreshSession: async () => {} }}><ReportsPage /></Context.Provider>);
  return fetcher;
}
const NAME = '=HYPERLINK("x") <img src=x onerror=alert(1)> 🏢 ' + 'long '.repeat(40).trim();
const items = [
  week(LAST, [total('a.test', 300, { blocked: 30, sensitive: 150 }), total('b.test', 100, { blocked: null })], { service_members: [{ ...total('a.test', 200), name: NAME }, { ...total('a.test', 50), name: 'unassigned' }], services_withheld: true }),
  week(BEFORE, [total('a.test', 200, { blocked: 30, sensitive: 100 }), total('b.test', 100)], { service_members: [{ ...total('a.test', 100), name: NAME }] }),
  week('2026-11-30'),
];
afterEach(() => { vi.restoreAllMocks(); });

describe('weekly report page', () => {
  it('reads one light answer and leads with what changed', async () => {
    const fetcher = show({ items });
    expect(await screen.findByText('400 requests.')).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(String(fetcher.mock.calls[0][0])).toBe('/api/shadow/aggregate?weeks=12');
    expect(screen.getByText(/\+33% compared with the previous period/)).toBeInTheDocument();
    expect(screen.getByText('a.test comes first with 75% of requests.')).toBeInTheDocument();
    expect(screen.getByText('38% of requests are sensitive. At least 8% of requests were blocked.')).toBeInTheDocument();
    expect(screen.getByText('a.test: +50% requests')).toBeInTheDocument();
    expect(screen.getByText('a.test: 50% sensitive requests')).toBeInTheDocument();
    expect(screen.getByText('No report published for the weeks of: 12/07.')).toBeInTheDocument();
    expect(screen.getByText('Fewer than 5 people')).toBeInTheDocument();
  });

  it('opens a service on its groups, and writes any name as plain text', async () => {
    show({ items });
    fireEvent.click(await screen.findByRole('button', { name: 'a.test' }));
    const list = within(screen.getByRole('button', { name: 'a.test' }).closest('tbody')!);
    expect(list.getByText(NAME)).toBeInTheDocument();
    expect(list.getByText('200')).toBeInTheDocument();
    expect(document.querySelector('img')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'b.test' }));
    expect(screen.getByText(/it could reveal the use of fewer than 5 people/)).toBeInTheDocument();
  });

  it('drops every percentage when four weeks have nothing to compare with', async () => {
    show({ items });
    fireEvent.click(await screen.findByRole('button', { name: '4 weeks' }));
    expect(screen.getByText('No comparable previous period.')).toBeInTheDocument();
    expect(screen.getByText(/Not compared: a report is missing/)).toBeInTheDocument();
    expect(screen.queryByText(/\+\d+%/)).toBeNull();
  });

  it('offers only what the reader may open', async () => {
    show({ items }, { permissions: ['reports.aggregate'] });
    await screen.findByText('400 requests.');
    expect(screen.queryByRole('link', { name: /Cartography/ })).toBeNull();
    expect(screen.queryByRole('link', { name: /CSV/ })).toBeNull();
    expect(screen.getByRole('button', { name: 'Print or save as PDF' })).toBeInTheDocument();
  });

  it('never links an aggregate-only reader to individual activity', async () => {
    show({ items }, { privacy: { aggregate_only: true } });
    await screen.findByText('400 requests.');
    expect(screen.queryByRole('link', { name: /Cartography/ })).toBeNull();
  });

  it('opens the map on the service and the period, and exports the chosen content', async () => {
    show({ items });
    const link = (await screen.findAllByRole('link', { name: 'View in Cartography · a.test' }))[0];
    const scope = new URLSearchParams(link.getAttribute('href')!.split('?')[1]);
    expect([scope.get('provider'), scope.get('from'), scope.get('to')]).toEqual(['a.test', '2026-12-21T00:00:00.000Z', '2026-12-27T23:59:59.999Z']);
    fireEvent.change(screen.getByRole('combobox', { name: 'Export content' }), { target: { value: 'service-members' } });
    expect(screen.getByRole('link', { name: 'Export CSV' })).toHaveAttribute('href', '/api/reports/export?breakdown=service-members');
  });

  it('names no sensitivity in Community', async () => {
    show({ items: items.map(item => ({ ...item, report: { ...item.report, services: item.report.services?.map(({ sensitive: _, ...row }) => row) } })) }, { edition: 'community' });
    await screen.findByText('400 requests.');
    expect(screen.queryByText(/sensitive/i)).toBeNull();
  });

  it('says why there is nothing yet, with or without older weeks', async () => {
    show({ items: [week(LAST)] });
    expect(await screen.findByText('The first detailed report is not published yet')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Export CSV' })).toBeInTheDocument();
  });

  it('prints in the light theme and gives the reader back their own', async () => {
    document.documentElement.dataset.theme = 'dark';
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    show({ items });
    fireEvent.click(await screen.findByRole('button', { name: 'Print or save as PDF' }));
    expect(print).toHaveBeenCalledTimes(1);
    fireEvent(window, new Event('beforeprint'));
    expect(document.documentElement.dataset.theme).toBe('light');
    fireEvent(window, new Event('afterprint'));
    expect(document.documentElement.dataset.theme).toBe('dark');
    delete document.documentElement.dataset.theme;
  });
});
