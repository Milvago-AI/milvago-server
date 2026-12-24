import { useContext, useEffect, useLayoutEffect, useState } from 'react';
import { ApiError, request } from './api';
import { Context, ErrorNotice, useText } from './ui';
import { secondFactorRequired } from './secondFactor';
import { historicalDisclosurePath } from './historicalDisclosure';
import type { HistoricalConversationSelection } from './historicalDisclosure';

type ContentResult = {
  id: string; device_id: string; occurred_at: string;
  content_state: 'available' | 'not_retained' | 'identity';
  content?: { prompt: string | null; response: string | null };
  content_expires_at?: string;
};

export function validHistoricalContent(value: unknown, device: string, event: string): value is ContentResult {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  if (row.id !== event || row.device_id !== device || typeof row.occurred_at !== 'string'
      || !Number.isFinite(Date.parse(row.occurred_at))
      || Object.keys(row).some(key => !['id', 'device_id', 'occurred_at', 'content_state', 'content', 'content_expires_at'].includes(key))) return false;
  if (row.content_state === 'not_retained' || row.content_state === 'identity') return row.content === undefined && row.content_expires_at === undefined;
  if (row.content_state !== 'available' || typeof row.content_expires_at !== 'string'
      || !Number.isFinite(Date.parse(row.content_expires_at)) || Date.parse(row.content_expires_at) <= Date.now()) return false;
  if (!row.content || typeof row.content !== 'object' || Array.isArray(row.content)) return false;
  const content = row.content as Record<string, unknown>;
  if (Object.keys(content).length !== 2 || !Object.hasOwn(content, 'prompt') || !Object.hasOwn(content, 'response')) return false;
  const validText = (text: unknown) => typeof text === 'string' && new TextEncoder().encode(text).length <= 32768;
  return (validText(content.prompt) && content.response === null) || (validText(content.response) && content.prompt === null);
}

// Reverification happens in a separate tab so private filters remain only in
// this component's memory. They must not enter the generic persisted MFA replay.
export function HistoricalError({ error }: { error: unknown }) {
  const { language, refreshSession } = useContext(Context);
  const t = useText();
  const [refreshError, setRefreshError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  if (!secondFactorRequired(error)) return <ErrorNotice error={error} />;
  return <div className="notice">
    <p>{t('historyContentVerification')}</p>
    <a className="button secondary" href={`/auth/login?mfa=1&lang=${encodeURIComponent(language)}`} target="_blank" rel="noopener noreferrer">{t('historyContentVerify')}</a>
    <button type="button" className="button secondary" disabled={busy} onClick={() => {
      setBusy(true); setRefreshError(undefined);
      void refreshSession().catch(setRefreshError).finally(() => setBusy(false));
    }}>{t('historyContentRefreshSession')}</button>
    <ErrorNotice error={refreshError} />
  </div>;
}

export function HistoricalEventContent({ job, page, device, event, conversation, close }: {
  job: string; page: number; device: string; event: string; conversation?: HistoricalConversationSelection; close: () => void;
}) {
  const t = useText();
  const [value, setValue] = useState<ContentResult>();
  const [error, setError] = useState<unknown>();
  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => { controller.abort(); setError(new ApiError(504, 'read_timeout', 'The content load took too long. Retry shortly.')); }, 12000);
    setValue(undefined); setError(undefined);
    const path = historicalDisclosurePath(job, page, device, event, 'content', conversation);
    if (!path) { window.clearTimeout(timeout); setError(new Error('Invalid historical selection.')); return; }
    void request<unknown>(path, { signal: controller.signal }).then(result => {
      if (!controller.signal.aborted) {
        if (!validHistoricalContent(result, device, event)) throw new Error('Invalid historical content response.');
        setValue(result);
      }
    }).catch(failure => { if (!controller.signal.aborted) setError(failure); }).finally(() => window.clearTimeout(timeout));
    return () => { controller.abort(); window.clearTimeout(timeout); };
  }, [job, page, device, event, conversation?.row, conversation?.ordinal]);
  // Keep the blur handler in sync with the committed verification notice
  // before the user can open its link or change tabs.
  useLayoutEffect(() => {
    const hide = () => { setValue(undefined); if (!secondFactorRequired(error)) close(); };
    const visibility = () => { if (document.visibilityState !== 'visible') hide(); };
    const remaining = value?.content_expires_at ? Date.parse(value.content_expires_at) - Date.now() : undefined;
    const timer = remaining === undefined ? undefined : window.setTimeout(hide, Math.max(0, Math.min(remaining, 30000)));
    window.addEventListener('blur', hide);
    window.addEventListener('milvago:privacy-changed', hide);
    document.addEventListener('visibilitychange', visibility);
    return () => { window.clearTimeout(timer); window.removeEventListener('blur', hide); window.removeEventListener('milvago:privacy-changed', hide); document.removeEventListener('visibilitychange', visibility); };
  }, [value, error, close]);
  return <section aria-label={t('historyContent')}>
    <button type="button" className="button secondary" onClick={close}>{t('close')}</button>
    {error ? <HistoricalError error={error} /> : !value ? <p>{t('loading')}</p>
      : value.content_state === 'identity' ? <p>{t('historyContentRevealRequired')}</p>
      : value.content_state === 'not_retained' ? <p>{t('historyContentNotRetained')}</p>
      : <><p>{t('historyContentTemporary')}</p><pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{value.content?.prompt ?? value.content?.response}</pre></>}
  </section>;
}
