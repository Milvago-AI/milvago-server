// Offline publisher and cross-language fixtures. Inputs are bytes, not JS objects
// that another implementation would need to reserialize to verify a signature.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';

const profiles = new Map([
  ['policy', 384 * 1024], ['catalog', 4 * 1024 * 1024],
  ['extension', 1024], ['installer', 48], ['release', 32 * 1024], ['runtime',16 * 1024], ['anchor', 32 * 1024], ['freshness', 1024]
]);
const identifier = /^[a-zA-Z0-9._-]{1,128}$/;
const sha384 = bytes => createHash('sha384').update(bytes).digest('hex');
const canonical = value => Buffer.from(JSON.stringify(value));
function requireValid(value) {
  if (!value) throw new Error('Invalid signed document');
}
function bytes64(value, max) {
  requireValid(typeof value === 'string' && value.length <= 4 * Math.ceil(max / 3));
  const bytes = Buffer.from(value, 'base64');
  requireValid(bytes.length > 0 && bytes.length <= max && bytes.toString('base64') === value);
  return bytes;
}
function context({kind, edition, organization, scope, revision, keyset}) {
  requireValid(profiles.has(kind) && ['community', 'commercial'].includes(edition));
  for (const id of [organization, scope, keyset]) {
    requireValid(typeof id === 'string' && identifier.test(id));
  }
  requireValid(typeof revision === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(revision) &&
    BigInt(revision) <= 18446744073709551615n);
  requireValid((['extension','installer','release','runtime','anchor'].includes(kind)) === (organization === 'publisher'));
  return ['milvago/v2', kind, edition, organization, scope, revision, keyset];
}
function keyPair(keys, kind, type) {
  const {ed, pq} = keys;
  requireValid(ed.type === type && ed.asymmetricKeyType === 'ed25519' && pq.type === type &&
    pq.asymmetricKeyType === (kind === 'freshness' ? 'ml-dsa-87' : 'slh-dsa-sha2-256s'));
  return [ed, pq];
}
export function publicKeys(keys) {
  return {ed: createPublicKey(keys.ed), pq: createPublicKey(keys.pq)};
}
export function publish(meta, payload, keys) {
  const fields = context(meta);
  requireValid(Buffer.isBuffer(payload) && payload.length > 0 && payload.length <= profiles.get(meta.kind));
  const body = canonical([...fields, payload.toString('base64')]);
  const signatures = keyPair(keys, meta.kind, 'private').map(key => sign(null, body, key).toString('base64'));
  const envelope = canonical([body.toString('base64'), ...signatures]);
  // Catch signer faults before any new document can be activated.
  requireValid(openDocument(meta, envelope, publicKeys(keys)).equals(payload));
  return envelope;
}
export function openDocument(expected, envelope, keys) {
  const fields = context(expected);
  const max = profiles.get(expected.kind);
  requireValid(Buffer.isBuffer(envelope) && envelope.length <= 2 * max + 65536);
  const wire = JSON.parse(envelope);
  requireValid(Array.isArray(wire) && wire.length === 3 && canonical(wire).equals(envelope));
  const body = bytes64(wire[0], Math.ceil(max / 3) * 4 + 1024);
  const sizes = [64, expected.kind === 'freshness' ? 4627 : 29792];
  keyPair(keys, expected.kind, 'public').forEach((key, index) => {
    const sig = bytes64(wire[index+1], sizes[index]);
    requireValid(sig.length === sizes[index] && verify(null, body, key, sig));
  });
  const doc = JSON.parse(body);
  requireValid(Array.isArray(doc) && doc.length === 8 && canonical(doc).equals(body));
  requireValid(fields.every((field, i) => doc[i] === field));
  return bytes64(doc[7], max);
}

// One cache instance per signing key set. Only immutable configuration bytes
// are shared across devices. A fresh attestation always identifies one device.
export function policyPublisher(durable, online) {
  keyPair(durable, 'policy', 'private');
  keyPair(online, 'freshness', 'private');
  const cache = new Map();
  return function issue(meta, payload, device, knownDigest, now) {
    requireValid(meta.kind === 'policy' && Buffer.isBuffer(payload) && payload.length <= profiles.get('policy'));
    requireValid(typeof device === 'string' && identifier.test(device));
    requireValid(Number.isSafeInteger(now) && now > 0 && Number.isSafeInteger(now + 900));
    const key = sha384(canonical([...context(meta), sha384(payload)]));
    let entry = cache.get(key);
    if (!entry) {
      const document = publish(meta, payload, durable);
      entry = {document, digest:sha384(document)};
      if (cache.size >= 32) cache.delete(cache.keys().next().value);
      cache.set(key, entry);
    }
    const proof = publish({...meta, kind:'freshness'}, canonical([device, entry.digest, now, now+900]), online);
    return {document: knownDigest === entry.digest ? null : Buffer.from(entry.document),
      digest:entry.digest, proof};
  };
}

export function verifyPolicy(meta, device, document, proof, durable, online, now) {
  requireValid(meta.kind === 'policy' && Number.isSafeInteger(now) && now > 0);
  const data = openDocument({...meta, kind:'freshness'}, proof, online);
  const value = JSON.parse(data);
  requireValid(Array.isArray(value) && value.length === 4 && canonical(value).equals(data));
  const [subject, digest, issued, expires] = value;
  requireValid(subject === device && Number.isSafeInteger(issued) && issued > 0 &&
    Number.isSafeInteger(expires) && expires === issued + 900 && issued <= now + 60 && now < expires);
  requireValid(Buffer.isBuffer(document) && document.length <= 2 * profiles.get('policy') + 65536 &&
    digest === sha384(document));
  return openDocument(meta, document, durable);
}

// Offline only. The returned bytes must be written unchanged, without a
// trailing newline. The generation is pinned independently by the endpoint.
export function publisherCompanion({kind, edition, scope, revision, keyset}, envelope, keys) {
  requireValid((kind === 'anchor' && scope === 'endpoint') ||
    (kind === 'runtime' && ['aarch64-apple-darwin','x86_64-apple-darwin'].includes(scope)) ||
    (kind === 'release' && ['macos','linux','windows'].includes(scope)));
  requireValid(revision !== '0' && typeof envelope === 'object' && envelope !== null);
  const {payload, signature} = envelope;
  bytes64(payload, 32768);
  requireValid(bytes64(signature, 64).length === 64);
  return publish({kind, edition, scope, revision, keyset, organization:'publisher'},
    canonical([payload, signature]), keys);
}

export function signPackage(meta, bytes, keys) {
  requireValid(Buffer.isBuffer(bytes) && bytes.length > 0 && meta.revision !== '0');
  if (meta.kind === 'installer') {
    requireValid(['macos','windows','linux'].includes(meta.scope) && bytes.length <= 65536);
    return publish({...meta, organization:'publisher'}, createHash('sha384').update(bytes).digest(), keys);
  }
  requireValid(meta.kind === 'extension' && ['chromium','firefox'].includes(meta.scope) &&
    typeof meta.id === 'string' && /^[a-zA-Z0-9._@-]{1,128}$/.test(meta.id) &&
    typeof meta.version === 'string' && /^[0-9]+(?:\.[0-9]+){1,3}$/.test(meta.version));
  return publish({...meta, organization:'publisher'}, canonical([meta.id,meta.version,sha384(bytes)]), keys);
}
