import { useContext, useEffect, useMemo, useState } from 'react';
import { Card, Context, Empty, Icon, Notice, PageBar, ResourceView, can, useResource, useText } from './ui';
import type { Translate } from './ui';
import { change, percent, summarize, trendOf } from './reportModel';
import type { Count, Highlight, ReportSummary, Trend, Usage, WeeklyReport } from './reportModel';
import { serializeCriteria } from './shadow/filters';

type Reports = { items: WeeklyReport[] };
const SHOWN = 8;

/** Numbers and weeks as the reader's language writes them. Weeks are UTC days. */
function useFormats() {
  const { language } = useContext(Context);
  return useMemo(() => {
    const day = new Intl.DateTimeFormat(language, { dateStyle: 'long', timeZone: 'UTC' });
    const short = new Intl.DateTimeFormat(language, { day: '2-digit', month: '2-digit', timeZone: 'UTC' });
    return {
      count: (value: number) => value.toLocaleString(language),
      day: (value: string) => day.format(new Date(value)),
      short: (value: string) => short.format(new Date(value)),
      signed: (value: number) => new Intl.NumberFormat(language, { style: 'percent', signDisplay: 'exceptZero' }).format(value / 100),
      share: (value: number) => new Intl.NumberFormat(language, { style: 'percent' }).format(value / 100),
    };
  }, [language]);
}
type Formats = ReturnType<typeof useFormats>;

function evolution(usage: { prompts: number; previous: number | undefined }, t: Translate, formats: Formats) {
  if (usage.previous === undefined) return '—';
  if (usage.previous === 0) return t('reportNew');
  const value = change(usage.prompts, usage.previous)!;
  return value === 0 ? t('reportStable') : formats.signed(value);
}

function variationText(summary: ReportSummary, t: Translate, formats: Formats) {
  const variation = summary.comparable ? change(summary.requests, summary.requestsBefore) : undefined;
  if (variation === undefined) return t('reportNoComparison');
  return variation === 0 ? t('reportSameLevel') : t('reportVariation', [formats.signed(variation)]);
}

function Essentials({ summary, sensitivity }: Readonly<{ summary: ReportSummary; sensitivity: boolean }>) {
  const t = useText(), formats = useFormats();
  const { requests, blocked, sensitive } = summary;
  const first = summary.services[0];
  const share = (count: Count, exact: 'reportShareBlocked' | 'reportShareSensitive', floor: 'reportShareBlockedFloor' | 'reportShareSensitiveFloor') =>
    t(count.partial ? floor : exact, [formats.share(percent(count.value, requests))]);
  return <Card title={t('reportEssentials')} className="report-essentials">
    <p><strong>{t('reportRequests', [formats.count(requests)])}</strong> {variationText(summary, t, formats)}</p>
    {requests > 0 && first && <p>{t('reportFirstService', [first.name, formats.share(percent(first.prompts, requests))])}</p>}
    {requests > 0 && <p>{sensitivity && `${share(sensitive, 'reportShareSensitive', 'reportShareSensitiveFloor')} `}{share(blocked, 'reportShareBlocked', 'reportShareBlockedFloor')}</p>}
  </Card>;
}

function highlightText(item: Highlight, t: Translate, formats: Formats): [string, string] {
  const { provider, from, to } = item;
  if (item.kind === 'new') return [t('reportItemNew', [provider]), t('reportItemNewDetail', [formats.count(to)])];
  if (item.kind === 'rise') return [t('reportItemRise', [provider, formats.signed(change(to, from)!)]), t('reportItemRiseDetail', [formats.count(from), formats.count(to)])];
  if (item.kind === 'blocked') return [t('reportItemBlocked', [provider]), t('reportItemBlockedDetail', [formats.count(from), formats.count(to)])];
  return [t('reportItemSensitive', [provider, formats.share(percent(to, from))]), t('reportItemSensitiveDetail', [formats.count(to), formats.count(from)])];
}

function Highlights({ summary }: Readonly<{ summary: ReportSummary }>) {
  const t = useText(), formats = useFormats(), { session } = useContext(Context);
  const opens = can(session, 'cartography.read') && !session.privacy?.aggregate_only;
  return <Card title={t('reportToReview')}>
    {summary.highlights.length === 0 && <p className="muted">{t('reportNothingToReview')}</p>}
    <ul className="report-items">{summary.highlights.map(item => {
      const [title, detail] = highlightText(item, t, formats);
      const scope = serializeCriteria({ provider: item.provider, from: `${summary.from}T00:00:00.000Z`, to: `${summary.to}T23:59:59.999Z` });
      return <li key={item.kind + item.provider}><div><strong>{title}</strong><span>{detail}</span></div>
        {opens && <a className="button small secondary" href={`#map?${scope}`} aria-label={`${t('reportOpenMap')} · ${item.provider}`}>{t('reportOpenMap')}</a>}</li>;
    })}</ul>
  </Card>;
}

function TrendChart({ weeks }: Readonly<{ weeks: Trend[] }>) {
  const t = useText(), formats = useFormats();
  const most = Math.max(...weeks.map(week => week.prompts), 1);
  const text = (week: Trend) => {
    if (week.state === 'measured') return formats.count(week.prompts);
    return t(week.state === 'older' ? 'reportWeekOlder' : 'reportWeekMissing');
  };
  return <Card title={t('reportTrend')}>
    <ol className="report-trend">{weeks.map((week, index) => <li key={week.week} className={index === weeks.length - 1 ? `${week.state} latest` : week.state}>
      <span className="report-trend-value">{week.state === 'measured' ? text(week) : <span className="sr-only">{text(week)}</span>}</span>
      <i aria-hidden="true" style={week.state === 'measured' ? { height: `${(week.prompts / most) * 100}%` } : undefined} />
      <span>{formats.short(week.week)}</span>
    </li>)}</ol>
    {weeks.some(week => week.state === 'older') && <p className="report-note">{t('reportTrendOlder')}</p>}
    {weeks.some(week => week.state === 'missing') && <p className="report-note">{t('reportTrendMissing', [weeks.filter(week => week.state === 'missing').map(week => formats.short(week.week)).join(', ')])}</p>}
  </Card>;
}

function CountCell({ count, k }: Readonly<{ count: Count; k: number }>) {
  const t = useText(), formats = useFormats();
  if (!count.partial) return <>{formats.count(count.value)}</>;
  return <>{count.value > 0 ? t('reportAtLeast', [formats.count(count.value)]) : t('reportFewerPeople', [k])}</>;
}

function Services({ summary, sensitivity }: Readonly<{ summary: ReportSummary; sensitivity: boolean }>) {
  const t = useText(), formats = useFormats();
  const [open, setOpen] = useState<string>(), [all, setAll] = useState(false);
  const most = Math.max(...summary.services.map(service => service.prompts), 1);
  const shown = all ? summary.services : summary.services.slice(0, SHOWN);
  const membersOf = (service: Usage) => summary.members.flatMap(member => member.services.filter(row => row.name === service.name).map(row => ({ name: member.name, prompts: row.prompts })))
    .sort((a, b) => b.prompts - a.prompts);
  return <Card title={t('services')} description={t(summary.breakdown === 'teams' ? 'reportServicesTeams' : 'reportServicesGroups')}>
    <div className="table-scroll"><table className="report-table">
      <thead><tr><th>{t('service')}</th><td className="report-bar" /><th>{t('requests')}</th><th>{t('reportEvolution')}</th>{sensitivity && <th>{t('reportSensitive')}</th>}<th>{t('blocked')}</th></tr></thead>
      {shown.map(service => {
        const expanded = open === service.name;
        const rows = expanded ? membersOf(service) : [];
        return <tbody key={service.name}><tr>
          <th scope="row"><button type="button" className="report-expand" aria-expanded={expanded} onClick={() => setOpen(expanded ? undefined : service.name)}><Icon name="chevron" size={14} /><span>{service.name}</span></button></th>
          <td className="report-bar"><span style={{ width: `${(service.prompts / most) * 100}%` }} /></td>
          <td>{formats.count(service.prompts)}</td><td>{evolution(service, t, formats)}</td>
          {sensitivity && <td><CountCell count={service.sensitive} k={summary.k} /></td>}<td><CountCell count={service.blocked} k={summary.k} /></td>
        </tr>{expanded && <tr className="report-members"><td colSpan={sensitivity ? 6 : 5}>{rows.length
          ? <ul>{rows.map(row => <li key={row.name}><span>{row.name === 'unassigned' ? t('unattributed') : row.name}</span><span>{formats.count(row.prompts)}</span></li>)}</ul>
          : t('reportNoMembers', [summary.k])}</td></tr>}</tbody>;
      })}
    </table></div>
    {summary.services.length > SHOWN && <button type="button" className="text-link report-more" aria-expanded={all} onClick={() => setAll(!all)}>{all ? t('reportShowLess') : t('reportShowAll', [summary.services.length])}</button>}
    {summary.visited > 0 && <p className="report-note">{t('reportVisited', [summary.visited])}</p>}
  </Card>;
}

function Members({ summary }: Readonly<{ summary: ReportSummary }>) {
  const t = useText(), formats = useFormats();
  const teams = summary.breakdown === 'teams';
  const named = summary.members.some(member => member.name !== 'unassigned');
  return <Card title={t(teams ? 'teams' : 'groups')}>
    {!named && <Notice tone="warning">{t('reportsNoBreakdown')}</Notice>}
    {named && <div className="table-scroll"><table className="report-table"><thead><tr><th>{t(teams ? 'privacyTeam' : 'group')}</th><th>{t('requests')}</th><th>{t('reportEvolution')}</th><th className="report-text">{t('reportMainServices')}</th></tr></thead>
      <tbody>{summary.members.map(member => <tr key={member.name}><th scope="row">{member.name === 'unassigned' ? t('unattributed') : member.name}</th><td>{formats.count(member.prompts)}</td><td>{evolution(member, t, formats)}</td><td className="report-text">{member.services.slice(0, 3).map(service => service.name).join(', ')}</td></tr>)}</tbody></table></div>}
  </Card>;
}

function Reliability({ summary }: Readonly<{ summary: ReportSummary }>) {
  const t = useText(), formats = useFormats();
  return <Card title={t('reportReliability')}><ul className="report-reliability">
    <li>{t('reportReliabilityPeople', [summary.k])}</li>
    {summary.withheld && <li>{t('reportReliabilityWithheld')}</li>}
    {summary.missing.length > 0 && <li>{t('reportTrendMissing', [summary.missing.map(week => formats.short(week)).join(', ')])}</li>}
  </ul></Card>;
}

const EXPORTS = ['services', 'service-members', 'teams', 'groups'] as const;
function ReportExport({ breakdown }: Readonly<{ breakdown: 'teams' | 'groups' }>) {
  const t = useText(), [chosen, setChosen] = useState<typeof EXPORTS[number]>('services');
  const names = { services: t('reportExportServices'), 'service-members': t(breakdown === 'teams' ? 'reportExportByTeam' : 'reportExportByGroup'), teams: t('reportExportTeamDetail'), groups: t('reportExportGroupDetail') };
  return <div className="export-control report-export"><label><span className="sr-only">{t('reportExportContent')}</span><select value={chosen} onChange={event => setChosen(event.target.value as typeof chosen)}>{EXPORTS.map(name => <option key={name} value={name}>{names[name]}</option>)}</select></label>
    <a className="button secondary small" href={`/api/reports/export?breakdown=${chosen}`} download="reports.csv"><Icon name="download" />{t('export')} CSV</a></div>;
}

/** Paper is white: the document prints in the light theme, whatever the screen shows. */
function useLightPrint() {
  useEffect(() => {
    const root = document.documentElement;
    let theme: string | undefined;
    const before = () => { theme = root.dataset.theme; root.dataset.theme = 'light'; };
    const after = () => { if (theme === undefined) delete root.dataset.theme; else root.dataset.theme = theme; };
    window.addEventListener('beforeprint', before);
    window.addEventListener('afterprint', after);
    return () => { window.removeEventListener('beforeprint', before); window.removeEventListener('afterprint', after); };
  }, []);
}

/**
 * The weekly report: what changed, what deserves a look, then the figures behind it. It
 * reads published aggregates only, so it names nobody and works in aggregate-only mode.
 */
export function ReportsPage() {
  const t = useText(), formats = useFormats(), { session } = useContext(Context);
  const resource = useResource<Reports>('/api/shadow/aggregate?weeks=12');
  const [span, setSpan] = useState(1);
  const items = useMemo(() => resource.data?.items ?? [], [resource.data]);
  const summary = useMemo(() => summarize(items, span), [items, span]);
  const sensitivity = session.edition === 'commercial';
  const compared = span === 1 ? 'reportComparedWeek' : 'reportComparedMonth';
  useLightPrint();
  const actions = items.length > 0 && <>
    <fieldset className="segment" aria-label={t('period')}>{[1, 4].map(weeks => <button key={weeks} type="button" aria-pressed={span === weeks} onClick={() => setSpan(weeks)}>{t(weeks === 1 ? 'reportOneWeek' : 'reportFourWeeks')}</button>)}</fieldset>
    {can(session, 'reports.export') && <ReportExport breakdown={summary?.breakdown ?? 'groups'} />}
    <button type="button" className="button secondary small" onClick={() => window.print()}><Icon name="file-text" />{t('printOrSaveAsPdf')}</button>
  </>;
  return <>
    <PageBar title={t('reports')} actions={actions} />
    <ResourceView resource={resource}>{() => {
      if (!items.length) return <Empty title={t('reportsInsufficientData')} />;
      if (!summary) return <Empty title={t('reportWaiting')}>{t('reportWaitingHelp')}</Empty>;
      return <div className="weekly-report">
        <div className="report-heading"><h2><span className="report-print">{session.organization.name} · </span>{t('reportPeriod', [formats.day(summary.from), formats.day(summary.to)])}</h2>
          <p>{t(summary.comparable ? compared : 'reportNotCompared')}</p></div>
        <Essentials summary={summary} sensitivity={sensitivity} />
        <Highlights summary={summary} />
        <TrendChart weeks={trendOf(items)} />
        <Services summary={summary} sensitivity={sensitivity} />
        <Members summary={summary} />
        <Reliability summary={summary} />
      </div>;
    }}</ResourceView>
  </>;
}
