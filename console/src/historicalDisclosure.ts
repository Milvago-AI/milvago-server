export type HistoricalConversationSelection = { row: number; ordinal: number };
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function historicalDisclosurePath(job: string, page: number, device: string, event: string,
  kind: 'content' | 'identity' | 'dlp', conversation?: HistoricalConversationSelection) {
  if (!uuid.test(job) || !uuid.test(device) || !uuid.test(event) || !Number.isSafeInteger(page) || page < 0 || page > 65535) return null;
  const base = `/api/history/jobs/${job}/pages/${page}`;
  if (conversation) {
    if (!Number.isSafeInteger(conversation.row) || conversation.row < 0 || conversation.row >= 64
      || !Number.isSafeInteger(conversation.ordinal) || conversation.ordinal < 1 || conversation.ordinal > 2 ** 40) return null;
    return `${base}/conversations/${conversation.row}/members/${conversation.ordinal}/${kind}`;
  }
  return kind === 'dlp' ? null : `${base}/${kind}/${device}/${event}`;
}
