import { useCallback, useEffect, useState } from 'react';
import { ApiError, request } from './api';
import { DateValue, useText } from './ui';
import { HistoricalError, HistoricalEventContent } from './HistoricalEventContent';
import { HistoricalEventIdentity } from './HistoricalEventIdentity';
import { HistoricalDLPDecisions, historicalDLPLabel, validHistoricalDLPRow } from './HistoricalDLP';
import { historicalDisclosurePath } from './historicalDisclosure';
import { secondFactorRequired } from './secondFactor';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const uint = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 2 ** 40;
const text = (value: unknown) => typeof value === 'string' && new TextEncoder().encode(value).length <= 4096 && !/\p{Cc}/u.test(value);
const date = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const id = (value: unknown): value is string => typeof value === 'string' && uuid.test(value);
const hasOnly = (value: Record<string, unknown>, fields: readonly string[]) => Object.keys(value).every(key => fields.includes(key));
const counts = ['members', 'events', 'prompts', 'responses', 'navigations', 'blocked', 'redirected', 'dlp_events'] as const;
const metadata = ['source', 'tool', 'provider', 'model', 'effort', 'session'] as const;
const headerFields = ['row', 'key', 'device_id', ...metadata, 'started_at', 'last_at', ...counts, 'has_attachment'];
export type HistoricalConversationHeader = Record<string, unknown> & Record<typeof counts[number], number>
  & Record<typeof metadata[number], string> & { row: number; key: string; device_id: string; started_at: string; last_at: string; has_attachment: boolean };
export function validHistoricalConversationHeader(value: unknown): value is HistoricalConversationHeader {
  if (!record(value) || !hasOnly(value, headerFields) || !uint(value.row) || value.row >= 64 || !text(value.key) || !value.key
    || !id(value.device_id) || metadata.some(key => !text(value[key])) || !['browser', 'native'].includes(String(value.source))
    || !date(value.started_at) || !date(value.last_at) || Date.parse(value.started_at) > Date.parse(value.last_at)
    || counts.some(key => !uint(value[key])) || typeof value.has_attachment !== 'boolean') return false;
  const row = value as HistoricalConversationHeader;
  return row.events > 0 && row.members >= row.events && row.prompts + row.responses + row.navigations <= row.events
    && row.blocked <= row.events && row.redirected <= row.events && row.dlp_events <= row.events;
}

type Member = Record<string, unknown> & Record<typeof metadata[number], string> & {
  id: string; device_id: string; ordinal: number; occurred_at: string; kind: string; action: string;
  characters: number | null; has_attachment: boolean; has_dlp: boolean;
};
type MemberPage = { items: Member[]; next: number; total: number; has_more: boolean };
const memberFields = ['ordinal', 'id', 'device_id', 'occurred_at', 'kind', ...metadata, 'action', 'characters', 'has_attachment', 'has_dlp'];
export function validHistoricalConversationMembers(value: unknown, header: HistoricalConversationHeader, after: number): value is MemberPage {
  if (!record(value) || !hasOnly(value, ['items', 'next', 'total', 'has_more']) || !uint(after) || after > header.members
    || !Array.isArray(value.items) || value.items.length !== Math.min(128, header.members - after)
    || value.total !== header.members || !uint(value.next) || value.next !== after + value.items.length || value.has_more !== (value.next < header.members)) return false;
  const seen = new Set<string>();
  for (const [index, row] of value.items.entries()) {
    if (!record(row) || !hasOnly(row, memberFields) || row.ordinal !== after + index + 1 || !id(row.id) || seen.has(row.id)
      || row.device_id !== header.device_id || !date(row.occurred_at) || metadata.some(key => !text(row[key]))
      || ['source', 'tool', 'provider'].some(key => row[key] !== header[key])
      || !text(row.kind) || !row.kind || !text(row.action)
      || row.characters !== null && !uint(row.characters) || typeof row.has_attachment !== 'boolean' || typeof row.has_dlp !== 'boolean') return false;
    const previous = value.items[index - 1];
    if (previous && (Date.parse(previous.occurred_at) < Date.parse(row.occurred_at)
      || Date.parse(previous.occurred_at) === Date.parse(row.occurred_at) && previous.id <= row.id)) return false;
    seen.add(row.id);
  }
  return true;
}

type DLPResult = { id: string; device_id: string; occurred_at: string; dlp_state: 'absent' | 'available';
  dlp?: { fingerprint: string; action: string; delivery: string; decisions: unknown[] }; dlp_expires_at?: string };
export function validHistoricalConversationDLP(value: unknown, member: Pick<Member, 'id' | 'device_id' | 'occurred_at'>): value is DLPResult {
  if (!record(value) || !hasOnly(value, ['id', 'device_id', 'occurred_at', 'dlp_state', 'dlp', 'dlp_expires_at'])
    || value.id !== member.id || value.device_id !== member.device_id || !date(value.occurred_at)
    || Date.parse(value.occurred_at) !== Date.parse(member.occurred_at)) return false;
  if (value.dlp_state === 'absent') return value.dlp === undefined && value.dlp_expires_at === undefined;
  if (value.dlp_state !== 'available' || !date(value.dlp_expires_at) || Date.parse(value.dlp_expires_at) <= Date.now()
    || !record(value.dlp) || !hasOnly(value.dlp, ['fingerprint', 'action', 'delivery', 'decisions'])) return false;
  return validHistoricalDLPRow({ id: value.id, occurred_at: value.occurred_at, channel: 'browser',
    action: value.dlp.action, delivery: value.dlp.delivery, policy_fingerprint: value.dlp.fingerprint, decisions: value.dlp.decisions });
}

function ConversationDLP({ job, page, row, member, close }: { job: string; page: number; row: number; member: Member; close: () => void }) {
  const t = useText();
  const [value, setValue] = useState<DLPResult>();
  const [error, setError] = useState<unknown>();
  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => { controller.abort(); setError(new ApiError(504, 'read_timeout', 'The DLP load took too long. Retry shortly.')); }, 12000);
    const path = historicalDisclosurePath(job, page, member.device_id, member.id, 'dlp', { row, ordinal: member.ordinal });
    setValue(undefined); setError(undefined);
    if (!path) { window.clearTimeout(timeout); setError(new Error('Invalid historical selection.')); return; }
    void request<unknown>(path, { signal: controller.signal }).then(result => {
      if (controller.signal.aborted) return;
      if (!validHistoricalConversationDLP(result, member)) throw new Error('Invalid historical DLP response.');
      setValue(result);
    }).catch(failure => { if (!controller.signal.aborted) setError(failure); }).finally(() => window.clearTimeout(timeout));
    return () => { controller.abort(); window.clearTimeout(timeout); };
  }, [job, page, row, member]);
  useEffect(() => {
    const hide = () => { setValue(undefined); if (!secondFactorRequired(error)) close(); };
    const visibility = () => { if (document.visibilityState !== 'visible') hide(); };
    const remaining = value?.dlp_expires_at ? Date.parse(value.dlp_expires_at) - Date.now() : undefined;
    const timer = remaining === undefined ? undefined : window.setTimeout(hide, Math.max(0, Math.min(remaining, 30000)));
    window.addEventListener('blur', hide); window.addEventListener('milvago:privacy-changed', hide); document.addEventListener('visibilitychange', visibility);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', hide); window.removeEventListener('milvago:privacy-changed', hide); document.removeEventListener('visibilitychange', visibility); };
  }, [value, error, close]);
  return <section aria-label={t('historyDLP')}><button type="button" className="button secondary" onClick={close}>{t('close')}</button>
    {error ? <HistoricalError error={error} /> : !value ? <p>{t('loading')}</p> : value.dlp_state === 'absent' ? <p>{t('historyConversationDLPAbsent')}</p>
      : <><p>{t('historyConversationDLPTemporary')}</p><p>{historicalDLPLabel(t, 'action', value.dlp?.action)} · {historicalDLPLabel(t, 'delivery', value.dlp?.delivery)}</p><HistoricalDLPDecisions value={value.dlp?.decisions} /></>}
  </section>;
}

function ConversationMembers({ job, page, header, content, identity, close }: {
  job: string; page: number; header: HistoricalConversationHeader; content: boolean; identity: boolean; close: () => void;
}) {
  const t = useText();
  const [after, setAfter] = useState(0);
  const [value, setValue] = useState<MemberPage>();
  const [error, setError] = useState<unknown>();
  const [target, setTarget] = useState<{ kind: 'content' | 'identity' | 'dlp'; member: Member }>();
  const clearTarget = useCallback(() => setTarget(undefined), []);
  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => { controller.abort(); setError(new ApiError(504, 'read_timeout', 'The message load took too long. Retry shortly.')); }, 12000);
    setValue(undefined); setError(undefined); setTarget(undefined);
    void request<unknown>(`/api/history/jobs/${job}/pages/${page}/conversations/${header.row}/messages/${after}`, { signal: controller.signal }).then(result => {
      if (controller.signal.aborted) return;
      if (!validHistoricalConversationMembers(result, header, after)) throw new Error('Invalid historical message response.');
      setValue(result);
    }).catch(failure => { if (!controller.signal.aborted) setError(failure); }).finally(() => window.clearTimeout(timeout));
    return () => { controller.abort(); window.clearTimeout(timeout); };
  }, [job, page, header, after]);
  useEffect(() => {
    const hide = () => { setValue(undefined); setTarget(undefined); close(); };
    const visibility = () => { if (document.visibilityState !== 'visible') hide(); };
    window.addEventListener('milvago:privacy-changed', hide); document.addEventListener('visibilitychange', visibility);
    return () => { window.removeEventListener('milvago:privacy-changed', hide); document.removeEventListener('visibilitychange', visibility); };
  }, [close]);
  return <section aria-label={t('messages')}><button type="button" className="button secondary" onClick={close}>{t('close')}</button>
    {error ? <HistoricalError error={error} /> : !value ? <p>{t('loading')}</p> : <>
      <p>{t('historyConversationMemberCount', [value.total])}</p>
      <div className="table-scroll"><table><thead><tr>{(['date', 'historyKind', 'historyModel', 'historyCharacters', 'historyContent', 'historyIdentity', 'historyDLP'] as const).map(key => <th key={key}>{t(key)}</th>)}</tr></thead><tbody>
        {value.items.map(member => <tr key={member.ordinal}><td><DateValue value={member.occurred_at} /></td><td>{member.kind}</td><td>{member.model || '—'}</td><td>{member.characters ?? '—'}</td>
          <td>{content && ['prompt', 'response'].includes(member.kind) ? <button type="button" className="button secondary" onClick={() => setTarget({ kind: 'content', member })}>{t('historyContentOpen')}</button> : '—'}</td>
          <td>{identity ? <button type="button" className="button secondary" onClick={() => setTarget({ kind: 'identity', member })}>{t('historyIdentityOpen')}</button> : '—'}</td>
          <td>{member.has_dlp ? <button type="button" className="button secondary" onClick={() => setTarget({ kind: 'dlp', member })}>{t('historyDLP')}</button> : '—'}</td></tr>)}
      </tbody></table></div>
      <div className="historical-pagination"><button type="button" className="button secondary" disabled={after === 0} onClick={() => setAfter(0)}>{t('historyConversationFirstMessages')}</button>
        <button type="button" className="button secondary" disabled={!value.has_more} onClick={() => setAfter(value.next)}>{t('historyNext')}</button></div>
    </>}
    {target?.kind === 'content' && <HistoricalEventContent key={`content:${target.member.ordinal}`} job={job} page={page} device={target.member.device_id} event={target.member.id} conversation={{ row: header.row, ordinal: target.member.ordinal }} close={clearTarget} />}
    {target?.kind === 'identity' && <HistoricalEventIdentity key={`identity:${target.member.ordinal}`} job={job} page={page} device={target.member.device_id} event={target.member.id} conversation={{ row: header.row, ordinal: target.member.ordinal }} close={clearTarget} />}
    {target?.kind === 'dlp' && <ConversationDLP key={`dlp:${target.member.ordinal}`} job={job} page={page} row={header.row} member={target.member} close={clearTarget} />}
  </section>;
}

export function HistoricalConversations({ job, page, items, content, identity }: { job: string; page: number; items: Record<string, unknown>[]; content: boolean; identity: boolean }) {
  const t = useText();
  const [selected, setSelected] = useState<HistoricalConversationHeader>();
  const close = useCallback(() => setSelected(undefined), []);
  if (items.length > 64 || items.some((item, index) => !validHistoricalConversationHeader(item) || item.row !== index)) return <HistoricalError error={new Error('Invalid historical conversation response.')} />;
  const headers = items as HistoricalConversationHeader[];
  return <><div className="table-scroll"><table><thead><tr>{(['historyProvider', 'historyTool', 'historyInventoryFirst', 'historyInventoryLast', 'messages', 'historyDetails'] as const).map(key => <th key={key}>{t(key)}</th>)}</tr></thead><tbody>
    {headers.map(header => <tr key={header.row}><td>{header.provider}</td><td>{header.tool}</td><td><DateValue value={header.started_at} /></td><td><DateValue value={header.last_at} /></td><td>
      <button type="button" className="button secondary" onClick={() => setSelected(header)}>{t('historyConversationMemberCount', [header.members])}</button>
    </td><td><details><summary>{t('historyDetails')}</summary><dl>
      <dt>{t('historyDeviceIdentifier')}</dt><dd className="mono">{header.device_id}</dd>
      <dt>{t('historySource')}</dt><dd>{header.source}</dd>
      <dt>{t('historyModel')}</dt><dd>{header.model || '—'}</dd>
      <dt>{t('effort')}</dt><dd>{header.effort || '—'}</dd>
      <dt>{t('accountSession')}</dt><dd>{header.session === 'signed_in' ? t('signedIn') : header.session === 'signed_out' ? t('signedOut') : '—'}</dd>
      <dt>{t('requests')}</dt><dd>{header.prompts}</dd><dt>{t('responses')}</dt><dd>{header.responses}</dd>
      <dt>{t('navigations')}</dt><dd>{header.navigations}</dd><dt>{t('blocked')}</dt><dd>{header.blocked}</dd>
      <dt>{t('redirected')}</dt><dd>{header.redirected}</dd><dt>{t('historyDLP')}</dt><dd>{header.dlp_events}</dd>
      <dt>{t('attachments')}</dt><dd>{header.has_attachment ? '✓' : '—'}</dd>
    </dl></details></td></tr>)}
  </tbody></table></div>
    {selected && <ConversationMembers key={`${job}:${page}:${selected.row}`} job={job} page={page} header={selected} content={content} identity={identity} close={close} />}
  </>;
}
