import { useEffect, useRef } from 'react';
import { useResource, useText } from './ui';

type Preparation = { preparing: true; retry_after_ms: number };

function preparation(value: unknown): Preparation | undefined {
  if (!value || typeof value !== 'object' || !('preparing' in value) || value.preparing !== true) return undefined;
  if (!('retry_after_ms' in value) || !Number.isSafeInteger(value.retry_after_ms) || Number(value.retry_after_ms) < 1000 || Number(value.retry_after_ms) > 30000) {
    throw new Error('Invalid preparation response');
  }
  return value as Preparation;
}

// Poll only an explicit preparation response. Errors retain the normal retry
// action, and a scope change, privacy invalidation or unmount cancels the timer.
export function usePreparedResource<T>(path: string) {
  const resource = useResource<T | Preparation>(path);
  const reload = useRef(resource.reload); reload.current = resource.reload;
  let pending: Preparation | undefined;
  let invalid: unknown;
  try { pending = preparation(resource.data); } catch (error) { invalid = error; }
  const delay = pending?.retry_after_ms;
  useEffect(() => {
    if (delay === undefined || resource.loading || resource.error) return;
    const timer = window.setTimeout(() => reload.current(), delay);
    return () => window.clearTimeout(timer);
  }, [delay, path, resource.data, resource.loading, resource.error]);
  return { ...resource, data: pending || invalid ? undefined : resource.data as T | undefined, error: resource.error ?? invalid, preparing: !!pending };
}

export function PreparationNotice() {
  const t = useText();
  return <output className="loading"><span className="spinner" aria-hidden="true"/>{t('inventoryPreparing')}</output>;
}
