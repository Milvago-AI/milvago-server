import type { Criteria } from './types';

// These names are query syntax, stable across console languages; they never become SQL.
export const eventQueryOperators = {
  service: 'provider', model: 'model', device: 'device_name', device_id: 'device_id', person: 'actor_id', app: 'tool',
  action: 'action', kind: 'kind', attachment: 'attachment', sensitivity: 'sensitivity',
  rule: 'dlp_rule', mode: 'dlp_mode', consequence: 'dlp_consequence', outcome: 'dlp_outcome', text: 'query',
} as const;
export type QueryOperators = Readonly<Record<string, string>>;
export type EventQueryError = { kind: 'syntax' | 'operator' | 'quote' | 'value' | 'limit' | 'single' | 'boolean' | 'unavailable' | 'invalid' | 'regex'; value?: string };
export type EventQueryResult = { ok: true; criteria: Criteria } | { ok: false; error: EventQueryError };
const singles = new Set(['attachment', 'query', 'dlp_rule', 'dlp_mode', 'dlp_consequence', 'dlp_outcome']);
const bytes = (value: string) => new TextEncoder().encode(value).length;
export const criterionValues = (criteria: Criteria, key: string): string[] => {
  const value = criteria[key]; const single = value ? [value] : []; return (Array.isArray(value) ? value : single).filter(Boolean) as string[];
};
const quote = (value: string) => /[\s"\\]/u.test(value) || !value ? JSON.stringify(value) : value;
const quoteGlobal = (value: string) => /^[a-z_][a-z0-9_]*:/i.test(value) || /^(AND|OR|NOT)$/.test(value) ? JSON.stringify(value) : quote(value);
export const regexFields: ReadonlySet<string> = new Set(Object.values(eventQueryOperators));
export const usesRegex = (criteria: Criteria, key: string) => criterionValues(criteria, 'regex').includes(key);

// POSIX ERE has no letter or digit escapes and no lazy quantifiers.
function portableSyntax(value: string): boolean {
  let inClass = false;
  for (let i = 0; i < value.length; i++) {
    if (value[i] === '\\') {
      if (++i === value.length || /[a-z0-9]/i.test(value[i])) return false;
      continue;
    }
    if (value[i] === '[') inClass = true;
    else if (value[i] === ']') inClass = false;
    else if (!inClass && '*+?}'.includes(value[i]) && value[i + 1] === '?') return false;
  }
  return true;
}

// Compile only for syntax; never execute a user expression in the browser.
// The API applies the shared bounded POSIX ERE subset and is authoritative.
export function validSearchRegex(value: string): boolean {
  if (!value || bytes(value) > 200 || /[\u0000-\u001f\u007f-\u009f]/u.test(value) || value.includes('(?') || value.includes('[[.') || value.includes('[[=')) return false;
  if (!portableSyntax(value)) return false;
  for (const count of value.matchAll(/(?<!\\)\{(\d+)(?:,(\d*))?\}/g)) {
    if (Number(count[1]) > 255 || (count[2] && Number(count[2]) > 255)) return false;
  }
  try { new RegExp(value, 'i'); return true; } catch { return false; }
}

/** Preserve commas in character classes, groups and counted repetitions. */
export function splitRegexSelections(input: string): string[] {
  const values: string[] = []; let start = 0, depth = 0, inClass = false, inRepeat = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\') { i++; continue; }
    if (ch === '[') inClass = true;
    else if (ch === ']') inClass = false;
    else if (!inClass) {
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      else if (ch === '{') inRepeat = true;
      else if (ch === '}') inRepeat = false;
      else if (ch === ',' && !depth && !inRepeat) { values.push(input.slice(start, i).trim()); start = i + 1; }
    }
  }
  values.push(input.slice(start).trim()); return values.filter(Boolean);
}

export function formatEventQuery(criteria: Criteria, operators: QueryOperators = eventQueryOperators): string {
  const regexFields = new Set(Object.values(operators));
  return Object.entries(operators).flatMap(([operator, key]) => {
    const exact = regexFields.has(key) && !usesRegex(criteria, key) ? '=' : '';
    return criterionValues(criteria, key).map(value => key === 'query' && usesRegex(criteria, key) ? quoteGlobal(value) : operator + ':' + quote(exact + value));
  }).join(' ');
}

type Failure = { ok: false; error: EventQueryError };
type Read = { ok: true; value: string; end: number };
type Term = Read & { operator?: string; quoted: boolean };
type Draft = { parsed: Criteria; patterns: Set<string>; literals: Set<string>; text: string[] };
const failure = (kind: EventQueryError['kind'], value?: string): Failure => ({ ok: false, error: { kind, value } });

function readQuoted(input: string, start: number): Read | Failure {
  let index = start + 1;
  while (index < input.length) {
    if (input[index] === '\\') { index += 2; continue; }
    if (input[index++] !== '"') continue;
    let value: string;
    try { value = JSON.parse(input.slice(start, index)); } catch { return failure('quote'); }
    if (index < input.length && !/\s/u.test(input[index])) return failure('syntax');
    return { ok: true, value, end: index };
  }
  return failure('quote');
}

function readBare(input: string, start: number): Read | Failure {
  let end = start; while (end < input.length && !/\s/u.test(input[end])) end++;
  const value = input.slice(start, end);
  return value.includes('"') ? failure('quote') : { ok: true, value, end };
}

function readTerm(input: string, start: number, operators: QueryOperators): Term | Failure {
  let index = start;
  let operator: string | undefined;
  const prefix = /^([a-z_][a-z0-9_]*):/i.exec(input.slice(index));
  // A pasted URL remains literal metadata; an unknown field name is an error.
  if (prefix && !/^https?:\/\//i.test(input.slice(index))) {
    operator = prefix[1].toLowerCase(); index += prefix[0].length;
    if (!Object.hasOwn(operators, operator)) return failure('operator', operator);
  }
  if (index === input.length || /\s/u.test(input[index])) return failure('value', operator);
  const quoted = input[index] === '"';
  const read = quoted ? readQuoted(input, index) : readBare(input, index);
  if (!read.ok) return read;
  const { value, end } = read;
  if (!value.trim() || value.includes('\r') || value.includes('\n') || value.includes('\0')) return failure('value', operator);
  return { ok: true, operator, value, quoted, end };
}

// One field holds either patterns or exact literals, never both.
function claimMode({ patterns, literals }: Draft, key: string, exact: boolean): boolean {
  const [mine, other] = exact ? [literals, patterns] : [patterns, literals];
  if (other.has(key)) return false;
  mine.add(key);
  return true;
}

const byteLimit = (key: string) => key === 'query' || key.startsWith('dlp_') ? 100 : 200;

/** Stores one named criterion and returns the reason it was refused, if it was. */
function addCriterion(draft: Draft, key: string, raw: string, regexCapable: boolean): EventQueryError['kind'] | undefined {
  const { parsed, patterns } = draft;
  let value = raw;
  if (regexCapable) {
    const exact = value.startsWith('=');
    if (exact) value = value.slice(1);
    if (!value.trim()) return 'value';
    if (!claimMode(draft, key, exact)) return 'regex';
  }
  if (bytes(value) > byteLimit(key)) return 'limit';
  if (patterns.has(key) && !validSearchRegex(value)) return 'regex';
  const previous = criterionValues(parsed, key);
  if (previous.includes(value)) return undefined;
  if (singles.has(key) && previous.length) return 'single';
  if (previous.length >= 20) return 'limit';
  parsed[key] = previous.length ? [...previous, value] : value;
  return undefined;
}

function addTerm(draft: Draft, term: Term, operators: QueryOperators, regexFields: ReadonlySet<string>, allowedKeys?: ReadonlySet<string>): Failure | undefined {
  const { operator, value } = term;
  if (!operator) {
    if (!term.quoted && (/^(AND|OR|NOT)$/.test(value))) return failure('boolean');
    draft.text.push(value); return undefined;
  }
  const key = operators[operator];
  if (allowedKeys && !allowedKeys.has(key)) return failure('unavailable', operator);
  const problem = addCriterion(draft, key, value, regexFields.has(key));
  return problem ? failure(problem, operator) : undefined;
}

/** Bare words form one global pattern. */
function addText({ parsed, patterns, literals, text }: Draft): EventQueryError['kind'] | undefined {
  if (!text.length) return undefined;
  if (literals.has('query')) return 'single';
  const value = [...criterionValues(parsed, 'query'), ...text].join(' ');
  if (bytes(value) > 100) return 'limit';
  if (!validSearchRegex(value)) return 'regex';
  parsed.query = value; patterns.add('query');
  return undefined;
}

function replaceCriteria(base: Criteria, draft: Draft, operators: QueryOperators, regexFields: ReadonlySet<string>): Criteria {
  const criteria = { ...base };
  for (const key of Object.values(operators)) delete criteria[key];
  delete criteria.regex;
  Object.assign(criteria, draft.parsed);
  if (draft.patterns.size) criteria.regex = [...regexFields].filter(key => draft.patterns.has(key));
  return criteria;
}

/** Parse the whole draft before replacing any criterion. Context such as period is retained. */
export function parseEventQuery(input: string, base: Criteria, allowedKeys?: ReadonlySet<string>, operators: QueryOperators = eventQueryOperators): EventQueryResult {
  const regexFields = new Set(Object.values(operators));
  if (typeof input !== 'string') return failure('syntax');
  if (input.length > 2048) return failure('limit');
  const draft: Draft = { parsed: {}, patterns: new Set(), literals: new Set(), text: [] };
  let index = 0, terms = 0;
  while (index < input.length) {
    while (/\s/u.test(input[index] ?? '') && index < input.length) index++;
    if (index === input.length) break;
    if (++terms > 64) return failure('limit');
    const term = readTerm(input, index, operators);
    if (!term.ok) return term;
    index = term.end;
    const refused = addTerm(draft, term, operators, regexFields, allowedKeys);
    if (refused) return refused;
  }
  const textProblem = addText(draft);
  if (textProblem) return failure(textProblem, 'text');
  return { ok: true, criteria: replaceCriteria(base, draft, operators, regexFields) };
}
