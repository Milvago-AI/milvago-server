import { useEffect, useState } from 'react';
import { ApiError, request } from './api';
import { useText } from './ui';
import { secondFactorRequired } from './secondFactor';
import { HistoricalError } from './HistoricalEventContent';
import { historicalDisclosurePath } from './historicalDisclosure';
import type { HistoricalConversationSelection } from './historicalDisclosure';

type IdentityResult = {
  id: string; device_id: string; occurred_at: string;
  identity_state: 'available' | 'not_retained' | 'identity' | 'unattributed';
  identity?: { actor_id: string; name: string; account: string };
  identity_expires_at?: string;
};
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function validHistoricalIdentity(value: unknown, device: string, event: string): value is IdentityResult {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  if (row.id !== event || row.device_id !== device || typeof row.occurred_at !== 'string'
    || !Number.isFinite(Date.parse(row.occurred_at))
    || Object.keys(row).some(key => !['id', 'device_id', 'occurred_at', 'identity_state', 'identity', 'identity_expires_at'].includes(key))) return false;
  if (row.identity_state === 'identity' || row.identity_state === 'not_retained' || row.identity_state === 'unattributed') return row.identity === undefined && row.identity_expires_at === undefined;
  if (row.identity_state !== 'available' || typeof row.identity_expires_at !== 'string' || !Number.isFinite(Date.parse(row.identity_expires_at)) || Date.parse(row.identity_expires_at) <= Date.now()
    || !row.identity || typeof row.identity !== 'object' || Array.isArray(row.identity)) return false;
  const identity = row.identity as Record<string, unknown>;
  return Object.keys(identity).length === 3 && typeof identity.actor_id === 'string' && (identity.actor_id === '' || uuid.test(identity.actor_id))
    && typeof identity.name === 'string' && new TextEncoder().encode(identity.name).length <= 4096
    && typeof identity.account === 'string' && new TextEncoder().encode(identity.account).length <= 4096;
}

export function HistoricalEventIdentity({ job, page, device, event, conversation, close }: {
  job: string; page: number; device: string; event: string; conversation?: HistoricalConversationSelection; close: () => void;
}) {
  const t = useText();
  const [value, setValue] = useState<IdentityResult>();
  const [error, setError] = useState<unknown>();
  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => { controller.abort(); setError(new ApiError(504, 'read_timeout', 'The identity load took too long. Retry shortly.')); }, 12000);
    setValue(undefined); setError(undefined);
    const path = historicalDisclosurePath(job, page, device, event, 'identity', conversation);
    if (!path) { window.clearTimeout(timeout); setError(new Error('Invalid historical selection.')); return; }
    void request<unknown>(path, { signal: controller.signal }).then(result => {
      if (!controller.signal.aborted) {
        if (!validHistoricalIdentity(result, device, event)) throw new Error('Invalid historical identity response.');
        setValue(result);
      }
    }).catch(failure => { if (!controller.signal.aborted) setError(failure); }).finally(() => window.clearTimeout(timeout));
    return () => { controller.abort(); window.clearTimeout(timeout); };
  }, [job, page, device, event, conversation?.row, conversation?.ordinal]);
  useEffect(() => {
    const hide = () => { setValue(undefined); if (!secondFactorRequired(error)) close(); };
    const visibility = () => { if (document.visibilityState !== 'visible') hide(); };
    const remaining = value?.identity_expires_at ? Date.parse(value.identity_expires_at) - Date.now() : undefined;
    const timer = remaining === undefined ? undefined : window.setTimeout(hide, Math.max(0, Math.min(remaining, 30000)));
    window.addEventListener('blur', hide);
    window.addEventListener('milvago:privacy-changed', hide);
    document.addEventListener('visibilitychange', visibility);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', hide); window.removeEventListener('milvago:privacy-changed', hide); document.removeEventListener('visibilitychange', visibility); };
  }, [value, error, close]);
  return <section aria-label={t('historyIdentity')}>
    <button type="button" className="button secondary" onClick={close}>{t('close')}</button>
    {error ? <HistoricalError error={error} /> : !value ? <p>{t('loading')}</p>
      : value.identity_state === 'identity' ? <p>{t('historyIdentityRevealRequired')}</p>
      : value.identity_state === 'not_retained' ? <p>{t('historyIdentityNotRetained')}</p>
      : value.identity_state === 'unattributed' ? <p>{t('historyIdentityUnattributed')}</p>
      : <><p>{t('historyIdentityTemporary')}</p><dl><dt>{t('actor')}</dt><dd>{value.identity?.name || '—'}</dd><dt>{t('historyIdentityAccount')}</dt><dd>{value.identity?.account || '—'}</dd></dl></>}
  </section>;
}
