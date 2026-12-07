const prefix = 'MILVAGO-DATABASE-ORIGIN/1 ';
const unavailable = () => { throw Error('Database public origin is unavailable; preserve the installation and retry safely.'); };

// A database snapshot describes configuration, not current recovery authority.
// Never promote a missing/unconfirmed value to a confirmed bootstrap origin.
export function parseInstallationDatabaseOrigin(bytes) {
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 2112) unavailable();
    const frame = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (frame === prefix + 'uninitialized\n') return Object.freeze({ state: 'uninitialized' });
    if (frame === prefix + 'unconfirmed\n') return Object.freeze({ state: 'unconfirmed' });
    const start = prefix + 'confirmed ';
    if (!frame.startsWith(start) || !frame.endsWith('\n')) unavailable();
    const origin = frame.slice(start.length, -1);
    if (!origin || Buffer.byteLength(origin) > 2048 || /[^\x21-\x7e]/u.test(origin)) unavailable();
    const parsed = new URL(origin);
    // URL parsing accepts punctuation that downstream configuration formats
    // interpret as placeholders or templates instead of literal host names.
    if ([...parsed.host].some(character => !'abcdefghijklmnopqrstuvwxyz0123456789._:-[]'.includes(character))) unavailable();
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== origin
        || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== '/') unavailable();
    return Object.freeze({ state: 'confirmed', origin });
  } catch { unavailable(); }
}
