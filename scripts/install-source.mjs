import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, readSync, lstatSync, opendirSync, realpathSync, mkdirSync, writeSync, fchmodSync, chmodSync, fsyncSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';

const manifestName = 'installation-source.json';
const signatureName = 'installation-source.sig';
const maxFileBytes = 4 * 1024 * 1024;
const maxTotalBytes = 16 * 1024 * 1024;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const fail = () => { throw new Error('Installation source authentication failed.'); };
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.getPrototypeOf(value) === Object.prototype;
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const revision = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value) && !/^0+$/.test(value);
const product = value => typeof value === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(value);
const keys = (value, expected) => plain(value) && Object.keys(value).sort().join('\0') === [...expected].sort().join('\0');

function assetPath(value) {
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\\')) return false;
  const parts = value.split('/');
  return parts.length <= 12 && parts.every(part => /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(part)
    && part !== '.' && part !== '..' && !/\.(?:key|pem|p12|pfx)$/i.test(part))
    && ![manifestName, signatureName].includes(value);
}

export function serializeInstallationSourceManifest(value) {
  if (!keys(value, ['schema', 'kind', 'product', 'sourceCommit', 'files']) || value.schema !== 1
    || value.kind !== 'milvago.installation-source' || !product(value.product) || !revision(value.sourceCommit)
    || !Array.isArray(value.files) || value.files.length === 0 || value.files.length > 256) fail();
  let previous = '', total = 0;
  const files = value.files.map(entry => {
    if (!keys(entry, ['path', 'bytes', 'sha256']) || !assetPath(entry.path) || entry.path <= previous
      || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > maxFileBytes || !digest(entry.sha256)) fail();
    previous = entry.path;
    total += entry.bytes;
    if (total > maxTotalBytes) fail();
    return { path: entry.path, bytes: entry.bytes, sha256: entry.sha256 };
  });
  const encoded = Buffer.from(JSON.stringify({ schema: 1, kind: value.kind, product: value.product, sourceCommit: value.sourceCommit, files }) + '\n');
  if (encoded.length > 131072) fail();
  return encoded;
}

function identity(stat) {
  return ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'].map(key => String(stat[key])).join(':');
}

function protectedOwner(stat, uid) {
  return (stat.uid === 0n || stat.uid === BigInt(uid)) && (stat.mode & 0o022n) === 0n;
}

function protectedRoot(directory, uid) {
  if (typeof directory !== 'string' || !isAbsolute(directory) || resolve(directory) !== directory
    || dirname(directory) === directory
    || directory.includes(',') || /[\0\r\n]/.test(directory) || realpathSync(directory) !== directory) fail();
  let path = directory;
  for (;;) {
    const stat = lstatSync(path, { bigint: true });
    if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0n && stat.uid !== BigInt(uid)) fail();
    // Sticky parents may contain our protected root; the root itself is never shared-writable.
    if ((stat.mode & 0o022n) !== 0n && (path === directory || (stat.mode & 0o1000n) === 0n)) fail();
    const parent = dirname(path);
    if (parent === path) break;
    path = parent;
  }
}

function protectedRead(path, maximum, uid) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.nlink !== 1n || !protectedOwner(before, uid)
      || before.size < 0n || before.size > BigInt(maximum)) fail();
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (count === 0) fail();
      offset += count;
    }
    const extra = Buffer.alloc(1);
    if (readSync(fd, extra, 0, 1, offset) !== 0 || identity(before) !== identity(fstatSync(fd, { bigint: true }))) fail();
    return { bytes, identity: identity(before) };
  } finally { closeSync(fd); }
}

function packageTree(directory, uid) {
  const files = new Map(), directories = new Map();
  let entries = 0;
  function walk(path, relative, depth) {
    if (depth > 12 || directories.size >= 257) fail();
    const before = lstatSync(path, { bigint: true });
    if (!before.isDirectory() || before.isSymbolicLink() || !protectedOwner(before, uid)) fail();
    directories.set(relative, identity(before));
    const handle = opendirSync(path, { bufferSize: 16 });
    try { for (let entry; (entry = handle.readSync()) !== null;) {
      if (++entries > 514 || !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(entry.name)) fail();
      const name = relative ? relative + '/' + entry.name : entry.name;
      const target = join(path, entry.name);
      const stat = lstatSync(target, { bigint: true });
      if (stat.isDirectory()) walk(target, name, depth + 1);
      else {
        if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || !protectedOwner(stat, uid)
          || ![manifestName, signatureName].includes(name) && !assetPath(name)) fail();
        if (files.size >= 258) fail();
        files.set(name, identity(stat));
      }
    } } finally { handle.closeSync(); }
    if (identity(before) !== identity(lstatSync(path, { bigint: true }))) fail();
  }
  walk(directory, '', 0);
  return { files, directories };
}

// This verifier belongs to the independently trusted bootstrap. Importing it
// from the unverified incoming package would not establish a trust boundary.
export function verifyInstallationSource(options) {
  try {
    if (!keys(options, ['directory', 'product', 'sourceCommit', 'publicKeyPath', 'publicKeySha256', 'requiredFiles'])
      || !product(options.product) || !revision(options.sourceCommit) || !digest(options.publicKeySha256)
      || !assetPath(options.publicKeyPath) || !Array.isArray(options.requiredFiles) || options.requiredFiles.length === 0
      || options.requiredFiles.length > 256 || options.requiredFiles.some(path => !assetPath(path))
      || new Set(options.requiredFiles).size !== options.requiredFiles.length || process.platform !== 'linux'
      || typeof process.getuid !== 'function' || !constants.O_NOFOLLOW || !constants.O_NONBLOCK) fail();
    const uid = process.getuid(), directory = options.directory;
    protectedRoot(directory, uid);
    const tree = packageTree(directory, uid);
    const read = (relative, maximum) => {
      const data = protectedRead(join(directory, relative), maximum, uid);
      if (data.identity !== tree.files.get(relative)) fail();
      return data.bytes;
    };
    const publicKey = read(options.publicKeyPath, 16384);
    if (sha256(publicKey) !== options.publicKeySha256) fail();
    if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----\r?\n?$/.test(new TextDecoder('utf-8', { fatal: true }).decode(publicKey))) fail();
    const key = createPublicKey({ key: publicKey, format: 'pem', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') fail();
    const manifest = read(manifestName, 131072);
    const encodedSignature = new TextDecoder('utf-8', { fatal: true }).decode(read(signatureName, 256));
    if (!/^[A-Za-z0-9+/]+={0,2}\n?$/.test(encodedSignature)) fail();
    const canonicalSignature = encodedSignature.endsWith('\n') ? encodedSignature.slice(0, -1) : encodedSignature;
    const signature = Buffer.from(canonicalSignature, 'base64');
    if (signature.length < 8 || signature.length > 80 || signature.toString('base64') !== canonicalSignature
      || !verifySignature('sha256', manifest, key, signature)) fail();
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifest));
    if (!manifest.equals(serializeInstallationSourceManifest(parsed)) || parsed.product !== options.product
      || parsed.sourceCommit !== options.sourceCommit) fail();
    const expected = new Set([manifestName, signatureName, ...parsed.files.map(entry => entry.path)]);
    const expectedDirectories = new Set(['']);
    for (const entry of parsed.files) {
      const parts = entry.path.split('/');
      for (let index = 1; index < parts.length; index++) expectedDirectories.add(parts.slice(0, index).join('/'));
    }
    if (expected.size !== tree.files.size || [...tree.files.keys()].some(path => !expected.has(path))
      || expectedDirectories.size !== tree.directories.size || [...tree.directories.keys()].some(path => !expectedDirectories.has(path))
      || !expected.has(options.publicKeyPath) || options.requiredFiles.some(path => !expected.has(path))) fail();
    let total = 0;
    for (const entry of parsed.files) {
      const bytes = read(entry.path, maxFileBytes);
      if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) fail();
      total += bytes.length;
    }
    const after = packageTree(directory, uid);
    for (const [name, value] of tree.files) if (after.files.get(name) !== value) fail();
    for (const [name, value] of tree.directories) if (after.directories.get(name) !== value) fail();
    if (after.files.size !== tree.files.size || after.directories.size !== tree.directories.size) fail();
    return Object.freeze({ product: parsed.product, sourceCommit: parsed.sourceCommit, manifestSha256: sha256(manifest),
      publicKeySha256: options.publicKeySha256, files: parsed.files.length, bytes: total });
  } catch { fail(); }
}

// The fresh destination is a separate public-source snapshot. Consumers must
// mount it read-only; no helper receives a writable view after this writer exits.
export function materializeInstallationSource(options) {
  try {
    if (!keys(options, ['directory', 'destination', 'product', 'sourceCommit', 'publicKeyPath', 'publicKeySha256', 'requiredFiles'])) fail();
    const { destination, ...sourceOptions } = options;
    const receipt = verifyInstallationSource(sourceOptions);
    const uid = process.getuid();
    protectedRoot(destination, uid);
    if (destination === options.directory || destination.startsWith(options.directory + '/') || options.directory.startsWith(destination + '/')) fail();
    const rootStat = lstatSync(destination, { bigint: true });
    if (rootStat.uid !== BigInt(uid) || (rootStat.mode & 0o7777n) !== 0o700n) fail();
    const handle = opendirSync(destination, { bufferSize: 1 });
    try { if (handle.readSync() !== null) fail(); } finally { handle.closeSync(); }
    const rootIdentity = String(rootStat.dev) + ':' + String(rootStat.ino);
    const directories = new Set(['']);
    const guard = () => {
      const stat = lstatSync(destination, { bigint: true });
      if (!stat.isDirectory() || stat.isSymbolicLink() || !protectedOwner(stat, uid)
        || stat.uid !== BigInt(uid) || String(stat.dev) + ':' + String(stat.ino) !== rootIdentity) fail();
    };
    const manifest = protectedRead(join(options.directory, manifestName), 131072, uid).bytes;
    if (sha256(manifest) !== receipt.manifestSha256) fail();
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifest));
    const copy = (relative, bytes) => {
      guard();
      const parts = relative.split('/');
      for (let index = 1; index < parts.length; index++) {
        const name = parts.slice(0, index).join('/');
        if (!directories.has(name)) {
          mkdirSync(join(destination, name), { mode: 0o700 });
          directories.add(name);
        }
        const stat = lstatSync(join(destination, name), { bigint: true });
        if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== BigInt(uid) || (stat.mode & 0o7777n) !== 0o700n) fail();
      }
      const fd = openSync(join(destination, relative), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o400);
      try {
        const stat = fstatSync(fd, { bigint: true });
        if (!stat.isFile() || stat.nlink !== 1n || stat.uid !== BigInt(uid)) fail();
        let offset = 0;
        while (offset < bytes.length) {
          const count = writeSync(fd, bytes, offset, bytes.length - offset);
          if (count === 0) fail();
          offset += count;
        }
        fchmodSync(fd, 0o444);
        fsyncSync(fd);
      } finally { closeSync(fd); }
    };
    for (const entry of parsed.files) {
      const bytes = protectedRead(join(options.directory, entry.path), maxFileBytes, uid).bytes;
      if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) fail();
      copy(entry.path, bytes);
    }
    copy(manifestName, manifest);
    copy(signatureName, protectedRead(join(options.directory, signatureName), 256, uid).bytes);
    const current = verifyInstallationSource(sourceOptions);
    if (current.manifestSha256 !== receipt.manifestSha256) fail();
    for (const relative of [...directories].sort((a, b) => b.length - a.length)) {
      guard();
      const path = relative ? join(destination, relative) : destination;
      chmodSync(path, relative ? 0o555 : 0o500);
      const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { fsyncSync(fd); } finally { closeSync(fd); }
    }
    const copied = verifyInstallationSource({ ...sourceOptions, directory: destination });
    if (JSON.stringify(copied) !== JSON.stringify(receipt)) fail();
    return copied;
  } catch { fail(); }
}
