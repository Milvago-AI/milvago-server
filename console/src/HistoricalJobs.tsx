import { useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { ApiError, request } from './api';
import { Context, DateValue, useText } from './ui';
import { ObjectDrawer, ObjectDrawerClose } from './ObjectDrawer';
import { emptyHistoricalDLP, historicalDLPFilters, HistoricalDLPControls, HistoricalDLPDecisions, historicalDLPLabel, validHistoricalDLPRow } from './HistoricalDLP';
import { emptyHistoricalDiscovery, historicalDiscoveryFilters, HistoricalDiscoveryControls, validHistoricalDiscoveryRow } from './HistoricalDiscovery';
import { historicalInventoryFilters, validHistoricalInventoryRow, historicalInventoryCell, inventoryColumns, inventoryUTCInput } from './HistoricalInventory';
import { HistoricalError, HistoricalEventContent } from './HistoricalEventContent';
import { HistoricalEventIdentity } from './HistoricalEventIdentity';
import { HistoricalConversations, validHistoricalConversationHeader } from './HistoricalConversations';
import { emptyHistoricalConversationFilters, HistoricalConversationFilterControls, historicalConversationFilters } from './HistoricalConversationFilters';
import './HistoricalJobs.css';

type Family = 'audit' | 'events' | 'health' | 'dlp' | 'discovery' | 'inventory' | 'conversations';
type WorkspaceScope = Family | 'ai-inventory';
type Job = { id: string; family: Family; state: 'queued' | 'running' | 'complete' | 'cancelled' | 'failed'; pages: number; created_at: string; expires_at: string; from: string; until: string; include_content?: boolean; include_identity?: boolean };
const identifier = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isFamily = (value: unknown): value is Family => value === 'audit' || value === 'events' || value === 'health' || value === 'dlp' || value === 'discovery' || value === 'inventory' || value === 'conversations';
const familyAllowed = (family: Family, only?: WorkspaceScope) => only === 'ai-inventory' ? family === 'health' || family === 'discovery' || family === 'inventory' : !only || family === only;
const providerIdentifier = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const splitIdentifiers = (value: string) => [...new Set(value.split(',').map(entry => entry.trim()).filter(Boolean))];
const healthColumns = ['received_at', 'id', 'device_id', 'tool', 'extension_version', 'window_start', 'window_end', 'catalog_state', 'catalog_revision', 'providers'];
const dlpColumns = ['occurred_at', 'id', 'device_id', 'event_id', 'channel', 'action', 'delivery', 'policy_fingerprint', 'decisions'];
const discoveryColumns = ['occurred_at', 'id', 'device_id', 'application_id', 'scope', 'entity_id', 'kind'];
const dateColumns = ['occurred_at', 'received_at', 'window_start', 'window_end', 'first_at', 'last_at'];
const healthCountKeys = ['navigations', 'prompts_network', 'prompts_dom', 'responses_dom'] as const;
type HealthCounters = { provider: string } & Record<typeof healthCountKeys[number], number>;
function healthCounters(value: unknown): value is HealthCounters[] {
  if (!Array.isArray(value) || value.length > 128) return false;
  const seen = new Set<string>();
  for (const row of value) {
    if (!row || typeof row !== 'object' || Array.isArray(row) || typeof row.provider !== 'string'
        || !providerIdentifier.test(row.provider) || seen.has(row.provider)
        || healthCountKeys.some(key => !Number.isSafeInteger(row[key]) || row[key] < 0 || row[key] > 1000000)) return false;
    seen.add(row.provider);
  }
  return true;
}

function HistoricalHealthCounters({ value }: { value: unknown }) {
  const t = useText();
  const [open, setOpen] = useState(false);
  if (!healthCounters(value) || !value.length) return '—';
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t('historyHealthProviderCount', [value.length])}</summary>
    {open && <ul>{value.map(row => <li key={row.provider}><strong>{row.provider}</strong> · {t('historyHealthCounterLine', healthCountKeys.map(key => row[key]))}</li>)}</ul>}
  </details>;
}
const pending = (job: Job) => job.state === 'queued' || job.state === 'running';
function checkedJob(value: Job, only?: WorkspaceScope): Job {
  if (!value || !identifier.test(value.id) || !isFamily(value.family) || !familyAllowed(value.family, only)
      || !['queued', 'running', 'complete', 'cancelled', 'failed'].includes(value.state)
      || !Number.isSafeInteger(value.pages) || value.pages < 0 || value.pages > 65536
      || (value.include_content !== undefined && typeof value.include_content !== 'boolean')
      || (value.include_identity !== undefined && typeof value.include_identity !== 'boolean')
      || ['created_at', 'expires_at', 'from', 'until'].some(key => typeof value[key as keyof Job] !== 'string'
        || !Number.isFinite(Date.parse(String(value[key as keyof Job]))))) throw new Error('Invalid historical response.');
  return value;
}
const utcDate = (offset: number) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);

// Requests and results stay in memory, scoped to the current actor and tenant.
// The server reauthorizes each page; a job identifier is never a download grant.
export function HistoricalJobs({ only }: { only?: WorkspaceScope }) {
  const { session } = useContext(Context);
  if(session.access_version&&!session.permissions.includes('history.query'))return null;
  return <HistoricalWorkspace only={only} key={`${session.organization.id}:${session.user.id}:${session.permissions.join(',')}:${Boolean(session.privacy?.aggregate_only)}:${only ?? '*'}`} />;
}

function HistoricalWorkspace({ only }: { only?: WorkspaceScope }) {
  const { session } = useContext(Context);
  const t = useText();
  const [families, setFamilies] = useState<Family[]>([]);
  const [contentFamilies, setContentFamilies] = useState<Family[]>([]);
  const [includeContent, setIncludeContent] = useState(false);
  const [identityFamilies, setIdentityFamilies] = useState<Family[]>([]);
  const [includeIdentity, setIncludeIdentity] = useState(false);
  const [subjects, setSubjects] = useState('');
  const [family, setFamily] = useState<Family>('audit');
  const contentAvailable = contentFamilies.includes(family);
  const identityAvailable = identityFamilies.includes(family);
  const sensitiveFamily = family === 'events' || family === 'conversations';
  const [jobs, setJobs] = useState<Job[]>([]);
  const [selected, setSelected] = useState<Job | null>(null);
  const [creating, setCreating] = useState(false);
  const [draftDirty, setDraftDirty] = useState(false);
  const [from, setFrom] = useState(() => utcDate(-1));
  const [until, setUntil] = useState(() => utcDate(0));
  const [inventoryFrom, setInventoryFrom] = useState(() => `${utcDate(-1)}T00:00:00`);
  const [inventoryUntil, setInventoryUntil] = useState(() => `${utcDate(0)}T00:00:00`);
  const [inventoryAvailable, setInventoryAvailable] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [providers, setProviders] = useState('');
  const [devices, setDevices] = useState('');
  const [conversationDraft, setConversationDraft] = useState(emptyHistoricalConversationFilters);
  const [dlpDraft, setDlpDraft] = useState(emptyHistoricalDLP);
  const [discoveryDraft, setDiscoveryDraft] = useState(emptyHistoricalDiscovery);
  const [lookup, setLookup] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState(0);
  const [items, setItems] = useState<Record<string, unknown>[] | null>(null);
  const [contentTarget, setContentTarget] = useState<{ device: string; event: string } | null>(null);
  const closeContent = useCallback(() => setContentTarget(null), []);
  const [identityTarget, setIdentityTarget] = useState<{ device: string; event: string } | null>(null);
  const closeIdentity = useCallback(() => setIdentityTarget(null), []);
  const accepted = useRef<{ wire: string; id: string } | null>(null);
  const operation = useRef<AbortController | null>(null);
  const mounted = useRef(false);

  useLayoutEffect(() => {
    const openRequested = (event: Event) => {
      const requested: unknown = event instanceof CustomEvent ? event.detail : undefined;
      if (!isFamily(requested) || !familyAllowed(requested, only) || busy || creating || selected || accepted.current || session.demo_read_only) return;
      if (!families.includes(requested)) {
        setError(new ApiError(409, 'historical_task_unavailable', 'This historical task is unavailable.'));
        return;
      }
      setError(null); setFamily(requested); setCreating(true);
    };
    window.addEventListener('milvago:open-history', openRequested);
    return () => window.removeEventListener('milvago:open-history', openRequested);
  }, [families, only, busy, creating, selected, session.demo_read_only]);

  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController();
    void request<{ families: unknown; metadata_only: boolean; available_from?: Record<string, unknown>; content_families?: unknown; identity_families?: unknown }>('/api/history/capabilities', { signal: controller.signal }).then(value => {
      if (controller.signal.aborted) return;
      if (!value?.metadata_only || !Array.isArray(value.families)) throw new Error('Invalid historical response.');
      if (value.content_families !== undefined && (!Array.isArray(value.content_families) || value.content_families.some(entry => entry !== 'events' && entry !== 'conversations'))) throw new Error('Invalid historical response.');
      setContentFamilies((value.content_families ?? []) as Family[]);
      if (value.identity_families !== undefined && (!Array.isArray(value.identity_families) || value.identity_families.some(entry => entry !== 'events' && entry !== 'conversations'))) throw new Error('Invalid historical response.');
      setIdentityFamilies((value.identity_families ?? []) as Family[]);
      const supported = value.families.filter((entry): entry is Family => isFamily(entry) && familyAllowed(entry, only));
      if (supported.includes('inventory')) {
        const available = value.available_from?.inventory;
        if (typeof available !== 'string' || !Number.isFinite(Date.parse(available))) throw new Error('Invalid historical response.');
        setInventoryAvailable(available);
        const minimum = Math.ceil(Date.parse(available) / 1000) * 1000;
        setInventoryFrom(previous => Date.parse(`${previous}Z`) < minimum ? inventoryUTCInput(minimum) : previous);
        setInventoryUntil(previous => Date.parse(`${previous}Z`) <= minimum ? inventoryUTCInput(Math.floor(Date.now() / 1000) * 1000) : previous);
      }
      setFamilies(supported);
      if (supported[0]) setFamily(only === 'ai-inventory' && supported.includes('inventory') ? 'inventory' : supported[0]);
    }).catch(failure => {
      if (!controller.signal.aborted && !(failure instanceof ApiError && [403, 404].includes(failure.status))) setError(failure);
    });
    return () => { mounted.current = false; controller.abort(); operation.current?.abort(); };
  }, [only]);

  useEffect(() => {
    const clear = () => {
      operation.current?.abort(); accepted.current = null;
      setCreating(false); setJobs([]); setSelected(null); setItems(null);
      setContentTarget(null); setIdentityTarget(null); setSubjects(''); setConversationDraft(emptyHistoricalConversationFilters());
      setIncludeContent(false); setIncludeIdentity(false); setDraftDirty(false); setError(null);
    };
    window.addEventListener('milvago:privacy-changed', clear);
    return () => window.removeEventListener('milvago:privacy-changed', clear);
  }, []);

  const remember = (job: Job) => {
    setJobs(previous => [job, ...previous.filter(old => old.id !== job.id)].slice(0, 20));
    setSelected(job);
  };
  const perform = async (work: (signal: AbortSignal) => Promise<void>) => {
    if (operation.current) return;
    const controller = new AbortController();
    operation.current = controller;
    const timer = window.setTimeout(() => controller.abort(), 12000);
    setBusy(true); setError(null); setItems(null); setContentTarget(null); setIdentityTarget(null);
    try { await work(controller.signal); }
    catch (failure) { if (mounted.current) setError(failure); }
    finally {
      window.clearTimeout(timer);
      if (operation.current === controller) operation.current = null;
      if (mounted.current) setBusy(false);
    }
  };
  const create = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const start = family === 'inventory' ? Date.parse(`${inventoryFrom}Z`) : Date.parse(`${from}T00:00:00Z`), end = family === 'inventory' ? Date.parse(`${inventoryUntil}Z`) : Date.parse(`${until}T00:00:00Z`);
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= end || end > Date.now() || end - start > 1095 * 86400000) {
      setError(new ApiError(400, 'historical_invalid_period', t('historyInvalidPeriod'))); return;
    }
    const providerIDs = family === 'health' || family === 'inventory' ? splitIdentifiers(providers) : [];
    const deviceIDs = family === 'health' || family === 'dlp' || family === 'discovery' || family === 'inventory' ? splitIdentifiers(devices.toLowerCase()) : [];
    if (family === 'health' && (providerIDs.length > 128 || deviceIDs.length > 128 || providerIDs.some(id => !providerIdentifier.test(id)) || deviceIDs.some(id => !identifier.test(id)))) {
      setError(new ApiError(400, 'historical_invalid_health_filters', t('historyHealthFiltersInvalid'))); return;
    }
    const inventory = family === 'inventory' ? historicalInventoryFilters(providerIDs, deviceIDs) : null;
    if (family === 'inventory' && !inventory) { setError(new ApiError(400, 'historical_invalid_inventory_filters', t('historyInventoryFiltersInvalid'))); return; }
    if (family === 'inventory' && !providerIDs.length && inventoryAvailable && start < Date.parse(inventoryAvailable)) {
      setError(new ApiError(400, 'historical_period_unavailable', t('historyInventoryPeriodUnavailable'))); return;
    }
    const dlp = family === 'dlp' ? historicalDLPFilters(dlpDraft, deviceIDs, search) : null;
    if (family === 'dlp' && !dlp) {
      setError(new ApiError(400, 'historical_invalid_dlp_filters', t('historyDLPFiltersInvalid'))); return;
    }
    const discovery = family === 'discovery' ? historicalDiscoveryFilters(discoveryDraft, deviceIDs, search) : null;
    if (family === 'discovery' && !discovery) {
      setError(new ApiError(400, 'historical_invalid_discovery_filters', t('historyDiscoveryFiltersInvalid'))); return;
    }
    const subjectIDs = sensitiveFamily && includeIdentity && identityAvailable ? splitIdentifiers(subjects.toLowerCase()) : [];
    if (subjectIDs.length > 128 || subjectIDs.some(id => !identifier.test(id))) { setError(new ApiError(400, 'historical_invalid_subjects', t('historySubjectsInvalid'))); return; }
    const conversation = family === 'conversations' ? historicalConversationFilters(conversationDraft, search, subjectIDs, session.edition === 'commercial') : null;
    if (family === 'conversations' && !conversation) { setError(new ApiError(400, 'historical_invalid_conversation_filters', t('historyConversationFiltersInvalid'))); return; }
    const filters = conversation ?? inventory ?? discovery ?? dlp ?? (family === 'health' ? { ...(providerIDs.length ? { providers: providerIDs } : {}), ...(deviceIDs.length ? { devices: deviceIDs } : {}) } : { ...(search ? { search } : {}), ...(subjectIDs.length ? { subjects: subjectIDs } : {}) });
    const query = { v: 1, family, from: new Date(start).toISOString(), until: new Date(end).toISOString(),
      filters, include_content: sensitiveFamily && contentAvailable && includeContent, include_identity: sensitiveFamily && identityAvailable && includeIdentity };
    const wire = JSON.stringify(query);
    if (new TextEncoder().encode(wire).length > 16 * 1024) {
      setError(new ApiError(400, 'historical_invalid_inventory_filters', t('historyInventoryFiltersInvalid'))); return;
    }
    if (!accepted.current || accepted.current.wire !== wire) accepted.current = { wire, id: crypto.randomUUID() };
    const id = accepted.current.id;
    void perform(async signal => {
      const job = checkedJob(await request<Job>('/api/history/jobs', { method: 'POST', body: query, csrf: session.csrf_token, idempotencyKey: id, signal }), only);
      if (signal.aborted) return;
      accepted.current = null;
      setCreating(false); setDraftDirty(false); setPage(0); remember(job);
    });
  };
  const open = (id: string) => {
    if (!identifier.test(id)) { setError(new ApiError(400, 'historical_invalid_identifier', t('historyInvalidIdentifier'))); return; }
    void perform(async signal => {
      const job = checkedJob(await request<Job>(`/api/history/jobs/${id}`, { signal }), only);
      if (!signal.aborted) { setPage(0); remember(job); }
    });
  };

  useEffect(() => {
    if (!selected || !pending(selected) || busy) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void request<Job>(`/api/history/jobs/${selected.id}`, { signal: controller.signal }).then(value => {
        const job = checkedJob(value, only);
        if (!controller.signal.aborted && !operation.current) remember(job);
      }).catch(failure => {
        if (!controller.signal.aborted) { setItems(null); setSelected(null); setError(failure); }
      });
    }, 2000);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [selected, busy, only]);

  useEffect(() => {
    if (!selected) return;
    const delay = Date.parse(selected.expires_at) - Date.now();
    const timer = window.setTimeout(() => { setItems(null); setSelected(null); }, Math.max(0, Math.min(delay, 86400000)));
    return () => window.clearTimeout(timer);
  }, [selected]);

  const readPage = (index: number) => {
    if (!selected || selected.state !== 'complete' || index < 0 || index >= selected.pages) return;
    const job = selected;
    void perform(async signal => {
      const result = await request<{ id: string; page: number; pages: number; items: Record<string, unknown>[] }>(`/api/history/jobs/${job.id}/pages/${index}`, { signal });
      if (result?.id !== job.id || result.page !== index || result.pages !== job.pages || !Array.isArray(result.items)
          || result.items.length > 128 || result.items.some(item => !item || typeof item !== 'object' || Array.isArray(item) || (job.family === 'health' && !healthCounters(item.providers))
            || (job.family === 'dlp' && !validHistoricalDLPRow(item))
            || (job.family === 'discovery' && !validHistoricalDiscoveryRow(item))
            || (job.family === 'conversations' && (!validHistoricalConversationHeader(item) || item.row !== result.items.indexOf(item)))
            || (job.family === 'inventory' && !validHistoricalInventoryRow(item)))) throw new Error('Invalid historical response.');
      if (!signal.aborted) { setPage(index); setItems(result.items); }
    });
  };
  const cancel = () => {
    if (!selected) return;
    const job = selected;
    void perform(async signal => {
      await request(`/api/history/jobs/${job.id}/cancel`, { method: 'POST', csrf: session.csrf_token, signal });
      if (!signal.aborted) remember({ ...job, state: 'cancelled', pages: 0 });
    });
  };
  const stateLabel = (state: Job['state']) => t(({ queued: 'historyQueued', running: 'historyRunning', complete: 'historyComplete', cancelled: 'historyCancelled', failed: 'historyFailed' } as const)[state]);
  const familyLabel = (value: Family) => t(({ audit: 'historyAudit', events: 'historyEvents', health: 'historyHealth', dlp: 'historyDLP', discovery: 'historyDiscovery', inventory: 'historyInventory', conversations: 'conversations' } as const)[value]);
  const columns = selected?.family === 'audit'
    ? ['occurred_at', 'id', 'actor', 'action', 'target', 'details']
    : selected?.family === 'health' ? healthColumns
    : selected?.family === 'dlp' ? dlpColumns
    : selected?.family === 'inventory' ? inventoryColumns
    : selected?.family === 'discovery' ? discoveryColumns
    : ['occurred_at', 'id', 'device_id', 'kind', 'provider', 'tool', 'model', 'source', 'action', 'characters', 'policy_revision'];
  const columnLabels = { occurred_at: t('date'), id: t('historyRecordIdentifier'), actor: t('actor'), action: t('action'), target: t('target'),
    details: t('historyDetails'), device_id: t('historyDeviceIdentifier'), kind: t('historyKind'), provider: t('historyProvider'),
    tool: t('historyTool'), model: t('historyModel'), source: t('historySource'), characters: t('historyCharacters'), policy_revision: t('historyPolicyRevision'),
    received_at: t('historyHealthReceived'), window_start: t('historyHealthWindowStart'), window_end: t('historyHealthWindowEnd'),
    extension_version: t('historyHealthExtensionVersion'), catalog_state: t('historyHealthCatalogueState'), catalog_revision: t('historyHealthCatalogueRevision'), providers: t('historyHealthCounters'),
    event_id: t('historyDLPEventIdentifier'), channel: t('dlpFieldChannel'), delivery: t('dlpDelivery'),
    policy_fingerprint: t('historyDLPFingerprint'), decisions: t('historyDLP'),
    type: t('historyInventoryType'), application: t('historyInventoryApplication'), devices: t('historyInventoryDevices'), instances: t('historyInventoryInstances'), visits: t('historyInventoryVisits'), blocked: t('historyInventoryBlocked'), states: t('historyInventoryStates'), first_at: t('historyInventoryFirst'), last_at: t('historyInventoryLast'),
    application_id: t('historyDiscoveryApplication'), scope: t('historyDiscoveryScope'), entity_id: t('historyDiscoveryEntity') };
  const catalogueStates = { ok: t('historyHealthCatalogueOK'), missing: t('historyHealthCatalogueMissing'), stale: t('historyHealthCatalogueStale') };
  if (!families.length) return error ? <HistoricalError error={error} /> : null;
  return <section className="panel table-panel historical-workspace">
    <div className="section-heading"><div><h2>{t('historyTitle')}</h2><p>{t('historyHelp')}</p></div>
      <button className="button secondary" disabled={busy || session.demo_read_only} onClick={() => { setError(null); setCreating(true); }}>{t('historyNew')}</button></div>
    {!creating && !selected && error ? <HistoricalError error={error} /> : null}
    <form className="historical-lookup" onSubmit={event => { event.preventDefault(); open(lookup); }}>
      <label>{t('historyIdentifier')}<input value={lookup} maxLength={36} onChange={event => setLookup(event.target.value)} required /></label>
      <button className="button secondary" disabled={busy} type="submit">{t('historyOpen')}</button>
    </form>
    {jobs.length ? <div className="table-scroll"><table><thead><tr><th>{t('date')}</th><th>{t('historyFamily')}</th><th>{t('status')}</th><th>{t('historyIdentifier')}</th></tr></thead><tbody>
      {jobs.map(job => <tr key={job.id}><td><DateValue value={job.created_at} /></td><td>{familyLabel(job.family)}</td><td>{stateLabel(job.state)}</td><td><button className="button secondary mono" disabled={busy} onClick={() => open(job.id)}>{job.id}</button></td></tr>)}
    </tbody></table></div> : <p>{t('historyVisitOnly')}</p>}
    {creating && <ObjectDrawer title={t('historyNew')} dirty={draftDirty || Boolean(accepted.current)} close={() => { if (!busy) setCreating(false); }}>
      <form className="historical-form" onSubmit={create}><p>{t('historyHelp')}</p>
        <label>{t('historyFamily')}<select value={family} onChange={event => { setFamily(event.target.value as Family); setDraftDirty(true); }} disabled={busy}>{families.map(value => <option key={value} value={value}>{familyLabel(value)}</option>)}</select></label>
        {sensitiveFamily && contentAvailable && <label className="dlp-checkbox"><input type="checkbox" checked={includeContent} disabled={busy} onChange={event => { setIncludeContent(event.target.checked); setDraftDirty(true); }} />{t('historyContentInclude')}</label>}
        {sensitiveFamily && identityAvailable && <><label className="dlp-checkbox"><input type="checkbox" checked={includeIdentity} disabled={busy} onChange={event => { setIncludeIdentity(event.target.checked); setDraftDirty(true); }} />{t('historyIdentityInclude')}</label>{includeIdentity && <label>{t('historySubjects')}<input value={subjects} maxLength={4735} disabled={busy} onChange={event => { setSubjects(event.target.value); setDraftDirty(true); }} /><small>{t('historySubjectsHelp')}</small></label>}</>}
        <label>{t('historyFrom')}<input type={family === 'inventory' ? 'datetime-local' : 'date'} step={family === 'inventory' ? 1 : undefined} required value={family === 'inventory' ? inventoryFrom : from} disabled={busy} onChange={event => { if (family === 'inventory') setInventoryFrom(event.target.value); else setFrom(event.target.value); setDraftDirty(true); }} /></label>
        <label>{t('historyUntil')}<input type={family === 'inventory' ? 'datetime-local' : 'date'} step={family === 'inventory' ? 1 : undefined} required value={family === 'inventory' ? inventoryUntil : until} max={family === 'inventory' ? inventoryUTCInput(Math.floor(Date.now() / 1000) * 1000) : utcDate(0)} disabled={busy} onChange={event => { if (family === 'inventory') setInventoryUntil(event.target.value); else setUntil(event.target.value); setDraftDirty(true); }} /></label>
        {family === 'inventory' ? <>
          <p>{t('historyInventoryHelp')}</p>
          {inventoryAvailable && <p>{t('historyInventoryAvailableFrom')} <time dateTime={inventoryAvailable}>{inventoryUTCInput(Math.ceil(Date.parse(inventoryAvailable) / 1000) * 1000).replace('T', ' ')} UTC</time></p>}
          <label>{t('historyInventoryProviders')}<input value={providers} maxLength={32767} disabled={busy} onChange={event => { setProviders(event.target.value); setDraftDirty(true); }} /></label>
          <label>{t('historyHealthDevices')}<input value={devices} maxLength={4735} disabled={busy} onChange={event => { setDevices(event.target.value); setDraftDirty(true); }} /></label>
        </> : family === 'health' ? <>
          <p>{t('historyHealthHelp')}</p>
          <label>{t('historyHealthProviders')}<input value={providers} maxLength={8319} disabled={busy} onChange={event => { setProviders(event.target.value); setDraftDirty(true); }} /></label>
          <label>{t('historyHealthDevices')}<input value={devices} maxLength={4735} disabled={busy} onChange={event => { setDevices(event.target.value); setDraftDirty(true); }} /></label>
        </> : <>
          {family === 'conversations' && <HistoricalConversationFilterControls draft={conversationDraft} disabled={busy} sensitivity={session.edition === 'commercial'} change={value => { setConversationDraft(value); setDraftDirty(true); }} />}
          {family === 'dlp' && <>
            <HistoricalDLPControls draft={dlpDraft} disabled={busy} change={value => { setDlpDraft(value); setDraftDirty(true); }} />
          </>}
          {family === 'discovery' && <HistoricalDiscoveryControls draft={discoveryDraft} disabled={busy} change={value => { setDiscoveryDraft(value); setDraftDirty(true); }} />}
          {(family === 'dlp' || family === 'discovery') && <>
            <label>{t('historyHealthDevices')}<input value={devices} maxLength={4735} disabled={busy} onChange={event => { setDevices(event.target.value); setDraftDirty(true); }} /></label>
          </>}
          <label>{t(family === 'conversations' ? 'historyConversationSearch' : 'historySearch')}<input value={search} maxLength={family === 'conversations' && conversationDraft.regex.includes('query') ? 100 : 512} disabled={busy} onChange={event => { setSearch(event.target.value); setDraftDirty(true); }} /></label>
          {family === 'conversations' && <>
            <label className="dlp-checkbox"><input type="checkbox" aria-label={`${t('historyConversationSearch')}: ${t('regularExpression')}`} checked={conversationDraft.regex.includes('query')} disabled={busy}
              onChange={event => { setConversationDraft({ ...conversationDraft, regex: event.target.checked ? [...conversationDraft.regex, 'query'] : conversationDraft.regex.filter(field => field !== 'query') }); setDraftDirty(true); }} />{t('regularExpression')}</label>
            <p>{t('historyConversationSearchHelp')}</p>
          </>}
        </>}
        {error ? <HistoricalError error={error} /> : null}
        <div className="dialog-actions"><ObjectDrawerClose /><button className="button" disabled={busy} type="submit">{t('historyPrepare')}</button></div>
      </form>
    </ObjectDrawer>}
    {selected && !creating && <ObjectDrawer title={t('historyTitle')} dirty={false} close={() => { if (!busy) { setSelected(null); setItems(null); } }}>
      <div className="dialog-body historical-results"><p className="mono">{selected.id}</p><p>{familyLabel(selected.family)} · {stateLabel(selected.state)}</p>
        <p>{t('historyExpires')} <DateValue value={selected.expires_at} /></p>
        {error ? <HistoricalError error={error} /> : null}
        {selected.state === 'complete' && selected.pages === 0 && <p>{t('historyEmpty')}</p>}
        {selected.state === 'complete' && selected.pages > 0 && <>
          <div className="historical-pagination"><button className="button secondary" disabled={busy || page === 0} onClick={() => readPage(page - 1)}>{t('historyPrevious')}</button>
            <button className="button secondary" disabled={busy} onClick={() => readPage(page)}>{t('historyReadPage', [page + 1, selected.pages])}</button>
            <button className="button secondary" disabled={busy || page + 1 >= selected.pages} onClick={() => readPage(page + 1)}>{t('historyNext')}</button></div>
          {items && (items.length ? selected.family === 'conversations' ? <HistoricalConversations key={`${selected.id}:${page}`} job={selected.id} page={page} items={items} content={Boolean(selected.include_content)} identity={Boolean(selected.include_identity)} /> : <div className="table-scroll"><table><thead><tr>{columns.map(column => <th key={column}>{columnLabels[column as keyof typeof columnLabels]}</th>)}{selected.family === 'events' && selected.include_content && <th>{t('historyContent')}</th>}{selected.family === 'events' && selected.include_identity && <th>{t('historyIdentity')}</th>}</tr></thead><tbody>{items.map((item, index) => <tr key={index}>
            {columns.map(column => <td key={column}>{dateColumns.includes(column) && typeof item[column] === 'string'
              ? <DateValue value={item[column] as string} />
              : selected.family === 'inventory' ? historicalInventoryCell(t, item, column)
              : column === 'decisions' ? <HistoricalDLPDecisions value={item[column]} />
              : selected.family === 'dlp' && ['channel', 'action', 'delivery'].includes(column) ? historicalDLPLabel(t, column, item[column])
              : column === 'providers' ? <HistoricalHealthCounters value={item[column]} />
              : column === 'catalog_state' ? (item[column] === 'ok' ? catalogueStates.ok : item[column] === 'missing' ? catalogueStates.missing : item[column] === 'stale' ? catalogueStates.stale : '—')
              : column === 'details' ? JSON.stringify(item[column] ?? {}).slice(0, 16384) : String(item[column] ?? '').slice(0, 4096)}</td>)}
            {selected.family === 'events' && selected.include_content && <td>{typeof item.id === 'string' && identifier.test(item.id) && typeof item.device_id === 'string' && identifier.test(item.device_id) && (item.kind === 'prompt' || item.kind === 'response')
              ? <button type="button" className="button secondary" disabled={busy} onClick={() => { setIdentityTarget(null); setContentTarget({ device: item.device_id as string, event: item.id as string }); }}>{t('historyContentOpen')}</button> : '—'}</td>}
            {selected.family === 'events' && selected.include_identity && <td>{typeof item.id === 'string' && identifier.test(item.id) && typeof item.device_id === 'string' && identifier.test(item.device_id)
              ? <button type="button" className="button secondary" disabled={busy} onClick={() => { setContentTarget(null); setIdentityTarget({ device: item.device_id as string, event: item.id as string }); }}>{t('historyIdentityOpen')}</button> : '—'}</td>}
          </tr>)}</tbody></table></div> : <p>{t('historyEmpty')}</p>)}
        </>}
        {contentTarget && <HistoricalEventContent key={`${selected.id}:${page}:${contentTarget.device}:${contentTarget.event}`} job={selected.id} page={page} device={contentTarget.device} event={contentTarget.event} close={closeContent} />}
        {identityTarget && <HistoricalEventIdentity key={`${selected.id}:${page}:${identityTarget.device}:${identityTarget.event}`} job={selected.id} page={page} device={identityTarget.device} event={identityTarget.event} close={closeIdentity} />}
        <div className="dialog-actions"><ObjectDrawerClose />{!['cancelled', 'failed'].includes(selected.state) && <button className="button secondary" disabled={busy || session.demo_read_only} onClick={cancel}>{t('historyCancel')}</button>}</div>
      </div>
    </ObjectDrawer>}
  </section>;
}
