// Offline only. The approver supplies the SHA-384 of the reviewed input and
// the pinned public keys independently of the files received for signature.
// Private PKCS#8 DER is read from inherited descriptors, never from argv.
import {createHash, createPrivateKey, createPublicKey, verify} from 'node:crypto';
import {readSync} from 'node:fs';
import {publicKeys, publisherCompanion, signPackage} from './signed-documents.mjs';

function check(value) {
  if (!value) throw new Error('Rejected input');
}

function readBounded(fd, limit) {
  const bytes = Buffer.alloc(limit + 1);
  try {
    let n = 0;
    while (n <= limit) {
      const size = readSync(fd, bytes, n, bytes.length - n, null);
      if (!size) break;
      n += size;
    }
    check(n > 0 && n <= limit);
    return bytes.subarray(0, n);
  } catch (e) {
    bytes.fill(0);
    throw e;
  }
}

function privateKey(fd) {
  const key = readBounded(fd, 16384);
  try {
    return createPrivateKey({key, type:'pkcs8', format:'der'});
  } finally {
    key.fill(0);
  }
}

function run([kind, edition, scope, digest, ...args]) {
  const pin = process.env.MILVAGO_PUBLISHER_V2;
  check(typeof pin === 'string' && pin.length < 512);
  const [keyset, revision] = pin.split(':');
  check(['release', 'anchor', 'installer', 'extension', 'runtime'].includes(kind));
  check(args.length === (kind === 'extension' ? 2 : 0));
  const bytes = readBounded(0, kind === 'extension' ? 32 * 1024 * 1024 : 65536);
  check(createHash('sha384').update(bytes).digest('hex') === digest);
  const keys = {ed: privateKey(3), pq: privateKey(4)};
  const pub = publicKeys(keys);
  const raw = key => key.export({format:'raw-public'}).toString('base64');
  check(pin === [keyset, revision, raw(pub.ed), raw(pub.pq)].join(':'));
  const meta = {kind, edition, scope, revision, keyset};
  if (kind === 'extension') return signPackage({...meta, id:args[0], version:args[1]}, bytes, keys);
  const parsed = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes));
  check(parsed && typeof parsed === 'object' && !Array.isArray(parsed));
  const macSource = kind === 'installer' && scope === 'macos' && Object.hasOwn(parsed, 'payload');
  if (kind !== 'installer' || macSource) {
    check(Object.keys(parsed).sort().join(',') === 'payload,signature');
    const original = process.env.MILVAGO_UPDATE_PUBLIC_KEY;
    check(typeof original === 'string' && original !== raw(pub.ed));
    const key = Buffer.from(original, 'base64');
    check(key.length === 32 && key.toString('base64') === original);
    const legacy = createPublicKey({format:'jwk', key:{kty:'OKP', crv:'Ed25519', x:key.toString('base64url')}});
    const message = Buffer.from(parsed.payload, 'base64');
    const sig = Buffer.from(parsed.signature,'base64');
    check(message.toString('base64') === parsed.payload && sig.toString('base64') === parsed.signature);
    const domain = macSource ? 'milvago.macos-installer-source.v1' :
      kind === 'runtime' ? 'milvago.macos-runtime-release.v2' : '';
    const signed = domain ? Buffer.concat([Buffer.from(domain+'\0'), message]) : message;
    check(verify(null, signed, legacy, sig));
    if (kind === 'runtime') {
      const runtime = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(message));
      check(message.length <= 8192 && runtime.kind === 'macos-runtime-release' && runtime.schema === 2);
      check(runtime.platform === 'macos' && runtime.edition === edition &&
        Array.isArray(runtime.architectures) && runtime.architectures.length === 1 &&
        runtime.architectures[0] === scope && typeof runtime.release === 'string' &&
        /^[0-9]+[.][0-9]+[.][0-9]+$/.test(runtime.release) &&
        typeof runtime.expires_at === 'string' && Date.parse(runtime.expires_at) > Date.now());
    }
    if (kind === 'anchor') {
      // The legacy key may authorize its own successor, never the independent
      // publisher key. The server also checks the configured destination.
      const change = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(message));
      check(Object.keys(change).sort().join(',') === 'expires_at,next_public_key');
      const next = change.next_public_key;
      check(typeof next === 'string' && next !== original && next !== raw(pub.ed));
      const decoded = Buffer.from(next, 'base64');
      check(decoded.length === 32 && decoded.toString('base64') === next && decoded.some(Boolean));
      check(typeof change.expires_at === 'string' && /T.*(?:Z|[+-][0-9]{2}:[0-9]{2})$/.test(change.expires_at) &&
        Date.parse(change.expires_at) > Date.now());
    }
    if (kind === 'release' || macSource) {
      const manifest = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(message));
      check(manifest.edition === edition && manifest.platform === scope);
      if (macSource) {
        check(manifest.schema === 1 && manifest.kind === 'macos-installer-source');
        return signPackage(meta, bytes, keys);
      }
    }
  }
  if (kind === 'installer') {
    check(typeof parsed.version === 'string' && typeof parsed.artifact === 'string' &&
      /^[a-f0-9]{64}$/.test(parsed.sha256) && Number.isSafeInteger(parsed.size) && parsed.size > 0);
    return signPackage(meta, bytes, keys);
  }
  check(Object.keys(parsed).sort().join(',') === 'payload,signature');
  return publisherCompanion(meta, parsed, keys);
}

try {
  process.stdout.write(run(process.argv.slice(2)));
} catch {
  process.stderr.write('Publisher signing failed. Check input digest, public pin, context and key descriptors.\n');
  process.exitCode = 1;
}
