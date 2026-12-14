import { useState } from 'react';
import { DlpDecisionList } from './dlp/DlpDecisions';
import { dlpAction, dlpOutcome } from './dlp/labels';
import type { DlpDecision } from './dlp/types';
import { useText } from './ui';
import type { Translate } from './ui';

const channel = ['browser', 'native'] as const;
const action = ['observe', 'block', 'transform', 'review'] as const;
const delivery = ['not_sent', 'prepared', 'observed', 'unknown', 'cancelled'] as const;
const deliveryLabels = { not_sent: 'dlpNotSent', prepared: 'dlpPrepared', observed: 'dlpObserved', unknown: 'dlpUnknown', cancelled: 'dlpCancelled' } as const;
const mode = ['active', 'simulation'] as const;
const consequence = ['observe', 'warn', 'block', 'mask', 'replace'] as const;
const outcome = ['unavailable', 'simulated', 'matched', 'blocked', 'overridden', 'prepared', 'final_blocked', 'observed', 'cancelled', 'observed_after_send'] as const;
const truth = ['true', 'unknown'] as const;
const hasValue = (values: readonly string[], value: unknown): value is string => typeof value === 'string' && values.includes(value);
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isUUID = (value: unknown) => typeof value === 'string' && uuid.test(value);
const isRecord = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const boundedText = (value: unknown, max: number) => typeof value === 'string' && !/\p{Cc}/u.test(value) && new TextEncoder().encode(value).length <= max;

export const emptyHistoricalDLP = { channel: '', action: '', delivery: '', mode: '', consequence: '', outcome: '', rule_id: '', event_id: '' };
export type HistoricalDLPDraft = typeof emptyHistoricalDLP;

export function historicalDLPFilters(draft: HistoricalDLPDraft, devices: string[], search: string) {
  const enums = { channel, action, delivery, mode, consequence, outcome };
  if (Object.entries(enums).some(([key, values]) => {
    const value = draft[key as keyof typeof enums];
    return value !== '' && !hasValue(values, value);
  }) || (draft.event_id !== '' && !isUUID(draft.event_id)) || !boundedText(draft.rule_id, 100) || !boundedText(search, 512)
      || devices.length > 128 || devices.some(device => !isUUID(device))) return null;
  const { action: kind, ...predicates } = draft;
  const dlp = Object.fromEntries(Object.entries(predicates).filter(([, value]) => value !== ''));
  return { ...(devices.length ? { devices } : {}), ...(kind ? { kinds: [kind] } : {}),
    ...(search ? { search } : {}), ...(Object.keys(dlp).length ? { dlp } : {}) };
}

export function validHistoricalDLPRow(item: Record<string, unknown>) {
  if (!isUUID(item.id) || typeof item.occurred_at !== 'string' || !Number.isFinite(Date.parse(item.occurred_at))
      || !hasValue(channel, item.channel) || !hasValue(action, item.action) || !hasValue(delivery, item.delivery)
      || typeof item.policy_fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(item.policy_fingerprint)
      || (item.device_id !== undefined && !isUUID(item.device_id)) || (item.event_id !== undefined && !isUUID(item.event_id))) return false;
  return validDecisions(item.decisions);
}

function validDecisions(value: unknown): value is DlpDecision[] {
  if (!Array.isArray(value) || value.length > 128) return false;
  const seen = new Set<string>();
  for (const d of value) {
    if (!isRecord(d) || typeof d.rule_id !== 'string' || !/^[A-Za-z0-9_.-]{1,100}$/.test(d.rule_id) || seen.has(d.rule_id)
        || typeof d.rule_revision !== 'number' || !Number.isSafeInteger(d.rule_revision) || d.rule_revision < 1
        || !d.rule_name || !boundedText(d.rule_name, 100) || !hasValue(mode, d.mode) || !hasValue(consequence, d.consequence)
        || !hasValue(truth, d.condition) || !hasValue(truth, d.scope) || !hasValue(outcome, d.outcome)
        || typeof d.occurrences !== 'number' || !Number.isSafeInteger(d.occurrences) || d.occurrences < 0 || d.occurrences > 2048) return false;
    seen.add(d.rule_id);
  }
  return true;
}

export function HistoricalDLPControls({ draft, change, disabled }: { draft: HistoricalDLPDraft; change: (next: HistoricalDLPDraft) => void; disabled: boolean }) {
  const t = useText();
  const select = <K extends keyof HistoricalDLPDraft, V extends string>(key: K, label: string, values: readonly V[], name: (value: V) => string) =>
    <label>{label}<select value={draft[key]} disabled={disabled} onChange={event => change({ ...draft, [key]: event.target.value })}>
      <option value="">{t('historyDLPAny')}</option>
      {values.map(value => <option key={value} value={value}>{name(value)}</option>)}
    </select></label>;
  return <>
    <p>{t('historyDLPHelp')}</p>
    {select('channel', t('dlpFieldChannel'), channel, value => historicalDLPLabel(t, 'channel', value))}
    {select('action', t('action'), action, value => dlpAction(t, value))}
    {select('delivery', t('dlpDelivery'), delivery, value => t(deliveryLabels[value]))}
    <label>{t('dlpRuleIdentifier')}<input value={draft.rule_id} maxLength={100} disabled={disabled} onChange={event => change({ ...draft, rule_id: event.target.value })} /></label>
    {select('mode', t('dlpMode'), mode, value => t(value === 'active' ? 'dlpActive' : 'dlpSimulation'))}
    {select('consequence', t('dlpConsequence'), consequence, value => dlpAction(t, value))}
    {select('outcome', t('dlpOutcome'), outcome, value => dlpOutcome(t, value))}
    <label>{t('historyDLPEventIdentifier')}<input value={draft.event_id} maxLength={36} disabled={disabled} onChange={event => change({ ...draft, event_id: event.target.value.toLowerCase() })} /></label>
  </>;
}

export function historicalDLPLabel(t: Translate, key: string, value: unknown) {
  if (key === 'channel' && hasValue(channel, value)) return t(value === 'browser' ? 'dlpWebSurface' : 'dlpLocalSurface');
  if (key === 'action' && hasValue(action, value)) return dlpAction(t, value);
  if (key === 'delivery' && hasValue(delivery, value)) return t(deliveryLabels[value as typeof delivery[number]]);
  return '—';
}

export function HistoricalDLPDecisions({ value }: { value: unknown }) {
  const t = useText();
  const [open, setOpen] = useState(false);
  if (!validDecisions(value) || value.length === 0) return '—';
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t('historyDLPDecisionCount', [value.length])}</summary>
    {open && <DlpDecisionList decisions={value} />}
  </details>;
}
