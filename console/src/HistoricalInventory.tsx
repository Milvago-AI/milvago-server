import { useText } from './ui';

export const inventoryColumns = ['type', 'application', 'devices', 'instances', 'visits', 'blocked', 'states', 'first_at', 'last_at'];
const deviceIdentifier = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const applicationIdentifier = /^[a-zA-Z0-9_.:/-]{1,160}$/;
const stateKeys = { executed: 'discoveryExecuted', indication: 'discoveryIndication', installed: 'discoveryInstalled', interface_recognized: 'discoveryInterface' } as const;
const text = (value: unknown, maximum: number): value is string => typeof value === 'string' && value.length > 0 && new TextEncoder().encode(value).length <= maximum && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
const count = (value: unknown, minimum = 0): value is number => Number.isSafeInteger(value) && Number(value) >= minimum;
const date = (value: unknown): value is string => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value));

export function historicalInventoryFilters(providers: string[], devices: string[]) {
  if (providers.length > 128 || devices.length > 128 || providers.some(value => !text(value, 253)) || devices.some(value => !deviceIdentifier.test(value))) return null;
  return { ...(providers.length ? { providers } : {}), ...(devices.length ? { devices } : {}) };
}

export function validHistoricalInventoryRow(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  if (!count(row.devices, 1) || !date(row.first_at) || !date(row.last_at) || Date.parse(row.first_at) > Date.parse(row.last_at)) return false;
  if (row.type === 'web') {
    const keys = ['type', 'provider', 'devices', 'visits', 'blocked', 'first_at', 'last_at'];
    return Object.keys(row).every(key => keys.includes(key)) && text(row.provider, 253) && count(row.visits, 1) && count(row.blocked)
      && row.devices <= row.visits && row.blocked <= row.visits;
  }
  if (row.type === 'native') {
    const keys = ['type', 'application', 'devices', 'instances', 'states', 'first_at', 'last_at'];
    return Object.keys(row).every(key => keys.includes(key)) && typeof row.application === 'string' && applicationIdentifier.test(row.application)
      && count(row.instances, 1) && row.devices <= row.instances && Array.isArray(row.states) && row.states.length > 0 && row.states.length <= 4
      && new Set(row.states).size === row.states.length && row.states.every(value => typeof value === 'string' && Object.hasOwn(stateKeys, value));
  }
  return false;
}

export function historicalInventoryCell(t: ReturnType<typeof useText>, row: Record<string, unknown>, column: string) {
  if (column === 'type') return t(row.type === 'web' ? 'historyInventoryWeb' : 'historyInventoryNative');
  if (column === 'application') return String(row.application ?? row.provider ?? '—');
  if (column === 'states') return Array.isArray(row.states) ? row.states.map(value => t(stateKeys[value as keyof typeof stateKeys])).join(', ') : '—';
  return String(row[column] ?? '—');
}

export const inventoryUTCInput = (milliseconds: number) => new Date(milliseconds).toISOString().slice(0, 19);
