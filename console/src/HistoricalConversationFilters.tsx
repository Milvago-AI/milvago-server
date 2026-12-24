import { useText } from './ui';
import { dlpAction, dlpOutcome } from './dlp/labels';

const fields = ['providers', 'devices', 'device_names', 'kinds', 'tools', 'models', 'actions', 'sensitivity', 'actors', 'attachment', 'dlp_rule', 'dlp_mode', 'dlp_consequence', 'dlp_outcome'] as const;
type Field = typeof fields[number];
const regexFields = [...fields, 'query'] as const;
type RegexField = typeof regexFields[number];
export type HistoricalConversationDraft = Record<Field, string> & { regex: RegexField[] };
export const emptyHistoricalConversationFilters = (): HistoricalConversationDraft => ({ providers: '', devices: '', device_names: '', kinds: '', tools: '', models: '', actions: '', sensitivity: '', actors: '', attachment: '', dlp_rule: '', dlp_mode: '', dlp_consequence: '', dlp_outcome: '', regex: [] });
const dlpChoices: Partial<Record<Field, readonly string[]>> = { dlp_mode: ['active', 'simulation'], dlp_consequence: ['observe', 'warn', 'block', 'mask', 'replace'],
  dlp_outcome: ['unavailable', 'simulated', 'matched', 'blocked', 'overridden', 'prepared', 'final_blocked', 'observed', 'cancelled', 'observed_after_send'] };
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const bounded = (value: unknown, limit: number): value is string => typeof value === 'string' && value.length <= limit && new TextEncoder().encode(value).length <= limit && !/\p{Cc}/u.test(value);

export function historicalConversationFilters(draft: HistoricalConversationDraft, search: string, subjects: string[], sensitivity: boolean) {
  if (!draft || !Array.isArray(draft.regex) || draft.regex.length > regexFields.length || new Set(draft.regex).size !== draft.regex.length
    || draft.regex.some(field => !regexFields.includes(field)) || !bounded(search, 512) || !Array.isArray(subjects) || subjects.length > 128 || subjects.some(id => typeof id !== 'string' || !uuid.test(id))) return null;
  if (draft.regex.includes('query') && !bounded(search, 100)) return null;
  if (!sensitivity && (draft.sensitivity !== '' || draft.regex.includes('sensitivity'))) return null;
  const lists: Partial<Record<Field, string[]>> = {};
  for (const field of fields.filter(value => value !== 'attachment')) {
    const value = draft[field];
    if (typeof value !== 'string' || value.length > 65536 || !bounded(value.replace(/\r?\n/g, ''), 32767)) return null;
    if (field.startsWith('dlp_') && !bounded(value, 100)) return null;
    const values = [...new Set(value.split(/\r?\n/).map(line => line.trim()).filter(Boolean))];
    const regex = draft.regex.includes(field);
    const count = field.startsWith('dlp_') ? 1 : regex ? 20 : field === 'providers' || field === 'devices' ? 128 : field === 'kinds' ? 32 : 20;
    const max = field.startsWith('dlp_') ? 100 : regex ? 200 : field === 'providers' ? 253 : field === 'devices' ? 36 : field === 'kinds' ? 64 : 200;
    if (values.length > count || values.some(value => !bounded(value, max) || field === 'devices' && !regex && !uuid.test(value))) return null;
    if (field === 'actors' && !regex && values.some(value => value !== 'unknown' && !uuid.test(value) && !/^os:[0-9a-f]{64}$/.test(value))) return null;
    lists[field] = values;
    if (!regex && values.length && (dlpChoices[field] && !dlpChoices[field]!.includes(values[0]) || field === 'dlp_rule' && !/^[A-Za-z0-9_.-]{1,100}$/.test(values[0]))) return null;
  }
  if (!bounded(draft.attachment, 200) || !draft.regex.includes('attachment') && !['', 'yes', 'no'].includes(draft.attachment)) return null;
  const regex = draft.regex.filter(field => field === 'query' ? !!search : field === 'attachment' ? !!draft.attachment : !!lists[field]?.length);
  const conversation = { ...(lists.device_names?.length ? { device_names: lists.device_names } : {}), ...(lists.tools?.length ? { tools: lists.tools } : {}), ...(lists.models?.length ? { models: lists.models } : {}),
    ...(lists.actions?.length ? { actions: lists.actions } : {}), ...(lists.sensitivity?.length ? { sensitivity: lists.sensitivity } : {}), ...(lists.actors?.length ? { actors: lists.actors } : {}),
    ...(lists.dlp_rule?.length ? { dlp_rule: lists.dlp_rule[0] } : {}), ...(lists.dlp_mode?.length ? { dlp_mode: lists.dlp_mode[0] } : {}),
    ...(lists.dlp_consequence?.length ? { dlp_consequence: lists.dlp_consequence[0] } : {}), ...(lists.dlp_outcome?.length ? { dlp_outcome: lists.dlp_outcome[0] } : {}),
    ...(draft.attachment ? { attachment: draft.attachment } : {}), ...(regex.length ? { regex } : {}) };
  return { ...(lists.providers?.length ? { providers: lists.providers } : {}), ...(lists.devices?.length ? { devices: lists.devices } : {}),
    ...(lists.kinds?.length ? { kinds: lists.kinds } : {}), ...(subjects.length ? { subjects } : {}), ...(search ? { search } : {}),
    ...(Object.keys(conversation).length ? { conversation } : {}) };
}

export function HistoricalConversationFilterControls({ draft, change, disabled, sensitivity }: {
  draft: HistoricalConversationDraft; change: (value: HistoricalConversationDraft) => void; disabled: boolean; sensitivity: boolean;
}) {
  const t = useText();
  const labels = { providers: t('historyProvider'), devices: t('historyDeviceIdentifier'), device_names: t('historyDeviceName'), kinds: t('historyKind'), tools: t('historyTool'),
    models: t('historyModel'), actions: t('action'), sensitivity: t('sensitivity'), actors: t('historyConversationActors'), attachment: t('attachments'), dlp_rule: t('dlpRuleIdentifier'), dlp_mode: t('dlpMode'), dlp_consequence: t('dlpConsequence'), dlp_outcome: t('dlpOutcome') };
  return <>
    <p>{t('historyConversationPredicatesHelp')}</p><p>{t('historyConversationRegexHelp')}</p><p>{t('historyConversationDLPHelp')}</p>
    {fields.filter(field => field !== 'sensitivity' || sensitivity).map(field => <div key={field}>
      <label>{labels[field]}{field === 'attachment' && !draft.regex.includes(field)
        ? <select value={draft[field]} disabled={disabled} onChange={event => change({ ...draft, [field]: event.target.value })}>
          <option value="">{t('historyDLPAny')}</option><option value="yes">{t('withAttachment')}</option><option value="no">{t('withoutAttachment')}</option>
        </select>
        : dlpChoices[field] && !draft.regex.includes(field)
          ? <select value={draft[field]} disabled={disabled} onChange={event => change({ ...draft, [field]: event.target.value })}>
            <option value="">{t('historyDLPAny')}</option>{dlpChoices[field]!.map(value => <option key={value} value={value}>{field === 'dlp_mode' ? t(value === 'active' ? 'dlpActive' : 'dlpSimulation') : field === 'dlp_consequence' ? dlpAction(t, value) : dlpOutcome(t, value)}</option>)}
          </select>
        : <textarea value={draft[field]} rows={field.startsWith('dlp_') ? 1 : 2} maxLength={field.startsWith('dlp_') ? 100 : field === 'attachment' ? 200 : field === 'providers' ? 32767 : field === 'devices' ? 4735 : 6431}
          disabled={disabled} onChange={event => change({ ...draft, [field]: event.target.value })} />}</label>
      <label className="dlp-checkbox"><input type="checkbox" aria-label={`${labels[field]}: ${t('regularExpression')}`} checked={draft.regex.includes(field)} disabled={disabled}
        onChange={event => change({ ...draft, regex: event.target.checked ? [...draft.regex, field] : draft.regex.filter(value => value !== field) })} />{t('regularExpression')}</label>
      {field === 'device_names' && <p>{t('historyConversationNamesHelp')}</p>}
      {field === 'actors' && <p>{t('historyConversationActorsHelp')}</p>}
    </div>)}
  </>;
}
