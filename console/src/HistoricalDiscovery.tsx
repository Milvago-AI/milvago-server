import { useText } from './ui';

export const emptyHistoricalDiscovery = { application_id: '', scope: '', entity_id: '', kind: '' };
export type HistoricalDiscoveryDraft = typeof emptyHistoricalDiscovery;

const discoveryID = /^[A-Za-z0-9_.:/-]{1,160}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isID = (value: unknown) => typeof value === 'string' && discoveryID.test(value);
const isUUID = (value: unknown) => typeof value === 'string' && uuid.test(value);
const bounded = (value: unknown, max: number) => typeof value === 'string' && !/\p{Cc}/u.test(value) && new TextEncoder().encode(value).length <= max;

export function historicalDiscoveryFilters(draft: HistoricalDiscoveryDraft, devices: string[], search: string) {
  const { kind, ...predicates } = draft;
  if (Object.values(predicates).some(value => value !== '' && !isID(value))
      || devices.length > 128 || devices.some(value => !isUUID(value)) || !bounded(kind, 64) || !bounded(search, 512)) return null;
  const discovery = Object.fromEntries(Object.entries(predicates).filter(([, value]) => value !== ''));
  return { ...(devices.length ? { devices } : {}), ...(kind ? { kinds: [kind] } : {}),
    ...(search ? { search } : {}), ...(Object.keys(discovery).length ? { discovery } : {}) };
}

export function validHistoricalDiscoveryRow(item: Record<string, unknown>) {
  return isUUID(item.id) && isUUID(item.device_id) && isID(item.scope) && isID(item.entity_id)
    && (item.application_id === '' || isID(item.application_id)) && !!item.kind && bounded(item.kind, 64)
    && typeof item.occurred_at === 'string' && Number.isFinite(Date.parse(item.occurred_at));
}

export function HistoricalDiscoveryControls({ draft, change, disabled }: { draft: HistoricalDiscoveryDraft; change: (next: HistoricalDiscoveryDraft) => void; disabled: boolean }) {
  const t = useText();
  const fields = {
    application_id: t('historyDiscoveryApplication'),
    scope: t('historyDiscoveryScope'),
    entity_id: t('historyDiscoveryEntity'),
    kind: t('historyKind'),
  };
  return <>
    <p>{t('historyDiscoveryHelp')}</p>
    {(Object.keys(fields) as (keyof HistoricalDiscoveryDraft)[]).map(field =>
      <label key={field}>{fields[field]}<input value={draft[field]} maxLength={field === 'kind' ? 64 : 160}
        disabled={disabled} onChange={event => change({ ...draft, [field]: event.target.value })} /></label>)}
  </>;
}
