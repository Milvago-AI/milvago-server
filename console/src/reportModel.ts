/** One published total. A null count is withheld: too few people are behind it to say. */
export type ReportTotal = { provider: string; prompts: number; responses: number; blocked: number | null; sensitive?: number | null };
export type WeeklyReport = {
  week_start: string;
  k: number;
  report: {
    services?: ReportTotal[];
    service_members?: (ReportTotal & { name: string })[];
    breakdown?: 'teams' | 'groups';
    services_withheld?: boolean;
  };
};

/** `partial`: at least one part of the sum is withheld, so the sum is a floor. */
export type Count = { value: number; partial: boolean };
export type Usage = { name: string; prompts: number; previous: number | undefined; blocked: Count; blockedBefore: Count; sensitive: Count };
export type Highlight = { kind: 'new' | 'rise' | 'blocked' | 'sensitive'; provider: string; from: number; to: number };
export type Trend = { week: string; state: 'measured' | 'older' | 'missing'; prompts: number };
export type ReportSummary = {
  from: string;
  to: string;
  /** Weeks of the period that carry no comparable report. */
  missing: string[];
  comparable: boolean;
  requests: number;
  requestsBefore: number;
  blocked: Count;
  sensitive: Count;
  services: Usage[];
  visited: number;
  breakdown: 'teams' | 'groups';
  members: (Usage & { services: Usage[] })[];
  withheld: boolean;
  highlights: Highlight[];
  k: number;
};

const DAY = 86_400_000;
/** The Monday `count` weeks after this one. Weeks are UTC, as the server publishes them. */
export function addWeeks(week: string, count: number) { return new Date(Date.parse(week) + count * 7 * DAY).toISOString().slice(0, 10); }

/** ISO weeks sort as text. */
function inOrder(weeks: Iterable<string>) { return [...weeks].sort((a, b) => a.localeCompare(b)); }

const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
const none = (): Count => ({ value: 0, partial: false });
function add(count: Count, value: number | null | undefined) {
  if (value === null) count.partial = true;
  else count.value += number(value);
}

function collect(rows: ReportTotal[], before: ReportTotal[], comparable: boolean, nameOf: (row: ReportTotal) => string): Usage[] {
  const usages = new Map<string, Usage>();
  const at = (row: ReportTotal) => {
    const name = nameOf(row);
    const usage = usages.get(name) ?? { name, prompts: 0, previous: comparable ? 0 : undefined, blocked: none(), blockedBefore: none(), sensitive: none() };
    usages.set(name, usage);
    return usage;
  };
  for (const row of rows) {
    const usage = at(row);
    usage.prompts += number(row.prompts);
    add(usage.blocked, row.blocked);
    add(usage.sensitive, row.sensitive);
  }
  if (comparable) for (const row of before) {
    const usage = at(row);
    usage.previous = (usage.previous ?? 0) + number(row.prompts);
    add(usage.blockedBefore, row.blocked);
  }
  return [...usages.values()].sort((a, b) => b.prompts - a.prompts || a.name.localeCompare(b.name));
}

/** Rounded percentage from `before` to `now`; undefined when nothing allows a comparison. */
export function change(now: number, before: number | undefined) {
  return before ? Math.round((now / before - 1) * 100) : undefined;
}
export function percent(part: number, whole: number) { return whole > 0 ? Math.round((part / whole) * 100) : 0; }

// Below these, a variation is noise on a small count rather than something to look at.
const RISE = 1.2, MIN_REQUESTS = 100, MIN_BLOCKED = 20, SENSITIVE_SHARE = 0.25, MOST = 5;

function highlightsOf(services: Usage[], comparable: boolean): Highlight[] {
  const found: Highlight[] = [];
  const kinds: Highlight['kind'][] = ['new', 'rise', 'blocked', 'sensitive'];
  for (const { name: provider, prompts, previous = 0, blocked, blockedBefore, sensitive } of services) {
    if (comparable && previous === 0 && prompts > 0) found.push({ kind: 'new', provider, from: 0, to: prompts });
    if (previous > 0 && prompts - previous >= MIN_REQUESTS && prompts >= previous * RISE) found.push({ kind: 'rise', provider, from: previous, to: prompts });
    // A withheld count on the older side would turn an unknown into a rise.
    if (previous > 0 && !blockedBefore.partial && blocked.value - blockedBefore.value >= MIN_BLOCKED && blocked.value >= blockedBefore.value * RISE)
      found.push({ kind: 'blocked', provider, from: blockedBefore.value, to: blocked.value });
    if (prompts >= MIN_REQUESTS && sensitive.value >= prompts * SENSITIVE_SHARE) found.push({ kind: 'sensitive', provider, from: prompts, to: sensitive.value });
  }
  found.sort((a, b) => kinds.indexOf(a.kind) - kinds.indexOf(b.kind) || b.to - a.to);
  return found.slice(0, MOST);
}

/** The last `span` published weeks against the `span` before, or undefined with no detailed week. */
export function summarize(items: WeeklyReport[], span: number): ReportSummary | undefined {
  const measured = new Map(items.filter(item => Array.isArray(item.report.services)).map(item => [item.week_start, item]));
  const last = inOrder(measured.keys()).at(-1);
  if (!last) return undefined;
  const weeks = (end: string) => Array.from({ length: span }, (_, index) => addWeeks(end, -index));
  const period = weeks(last), earlier = weeks(addWeeks(last, -span));
  const missing = period.filter(week => !measured.has(week)).reverse();
  const comparable = !missing.length && earlier.every(week => measured.has(week));
  const pick = (list: string[]) => list.flatMap(week => measured.get(week) ?? []);
  const now = pick(period), before = comparable ? pick(earlier) : [];
  const services = collect(now.flatMap(item => item.report.services ?? []), before.flatMap(item => item.report.services ?? []), comparable, row => row.provider);
  const breakdown = measured.get(last)!.report.breakdown ?? 'groups';
  const membersOf = (list: WeeklyReport[]) => list.filter(item => (item.report.breakdown ?? 'groups') === breakdown).flatMap(item => item.report.service_members ?? []);
  const rows = membersOf(now), rowsBefore = membersOf(before);
  const memberName = (row: ReportTotal) => (row as ReportTotal & { name: string }).name;
  const total = (pickCount: (usage: Usage) => Count) => services.reduce<Count>((sum, usage) => ({ value: sum.value + pickCount(usage).value, partial: sum.partial || pickCount(usage).partial }), none());
  return {
    from: period.at(-1)!, to: new Date(Date.parse(last) + 6 * DAY).toISOString().slice(0, 10), missing, comparable,
    requests: services.reduce((sum, usage) => sum + usage.prompts, 0),
    requestsBefore: services.reduce((sum, usage) => sum + (usage.previous ?? 0), 0),
    blocked: total(usage => usage.blocked), sensitive: total(usage => usage.sensitive),
    services: services.filter(usage => usage.prompts > 0 || usage.previous),
    visited: services.filter(usage => usage.prompts === 0 && !usage.previous).length,
    breakdown,
    members: collect(rows, rowsBefore, comparable, memberName).filter(usage => usage.prompts > 0)
      .map(usage => ({ ...usage, services: collect(rows.filter(row => memberName(row) === usage.name), [], false, row => row.provider).filter(service => service.prompts > 0) })),
    withheld: now.some(item => item.report.services_withheld),
    highlights: highlightsOf(services, comparable),
    k: Math.max(...now.map(item => item.k)),
  };
}

/** Up to `length` weeks ending at the latest one, starting no earlier than the first published. */
export function trendOf(items: WeeklyReport[], length = 12): Trend[] {
  const known = new Map(items.map(item => [item.week_start, item]));
  const weeks = inOrder(known.keys());
  const last = weeks.at(-1);
  if (!last) return [];
  return Array.from({ length }, (_, index) => addWeeks(last, index - length + 1)).filter(week => week >= weeks[0]).map(week => {
    const services = known.get(week)?.report.services;
    if (!known.has(week)) return { week, state: 'missing', prompts: 0 };
    if (!Array.isArray(services)) return { week, state: 'older', prompts: 0 };
    return { week, state: 'measured', prompts: services.reduce((sum, row) => sum + number(row.prompts), 0) };
  });
}
