import { constants } from 'node:fs';
import { lstat, open, rename, unlink } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size
  && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;

// Extend an existing deployment without regenerating its encryption or identity
// secrets. Replace the whole small file atomically only after checking it again.
export async function ensureProjectionCredentials(path, keys) {
  if (!Array.isArray(keys) || keys.length < 1 || keys.length > 4
      || new Set(keys).size !== keys.length
      || keys.some(key => typeof key !== 'string' || !/^[A-Z][A-Z0-9_]{0,63}$/.test(key))) {
    throw new Error('Invalid projection credential keys.');
  }
  const target = path instanceof URL ? fileURLToPath(path) : resolve(path);
  const before = await lstat(target, { bigint: true });
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1n || before.size > 65536n) {
    throw new Error('The environment must be a single regular file of at most 64 KiB.');
  }
  const handle = await open(target, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let text;
  try {
    if (!sameFile(before, await handle.stat({ bigint: true }))) {
      throw new Error('The environment changed while opening it.');
    }
    const buffer = Buffer.alloc(65537);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > 65536 || BigInt(bytesRead) !== before.size) {
      throw new Error('The environment changed while reading it.');
    }
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, bytesRead));
  } finally {
    await handle.close();
  }
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  let updated = text;
  for (const key of keys) {
    const pattern = new RegExp(`^[\\t ]*(?:export[\\t ]+)?${key}[\\t ]*=[\\t ]*([^\\r\\n]*)(?=\\r?$)`, 'gm');
    const matches = [...updated.matchAll(pattern)];
    if (matches.length > 1) throw new Error('Duplicate projection credential entries.');
    let value = matches.length === 1 ? matches[0][1].trim() : '';
    if (value.startsWith('"') || value.startsWith("'")) {
      const quoted = /^(['"])([A-Za-z0-9_-]*)\1(?:[\t ]+#.*)?$/.exec(value);
      if (!quoted) throw new Error('Invalid quoted projection credential.');
      value = quoted[2];
    } else {
      value = value.replace(/[\t ]+#.*$/, '').trimEnd();
    }
    if (matches.length === 1 && value !== '') {
      if (!/^[A-Za-z0-9_-]{32,128}$/.test(value)) {
        throw new Error('Projection credentials must contain 32 to 128 URL-safe characters.');
      }
      continue;
    }
    const entry = `${key}=${randomBytes(32).toString('hex')}`;
    if (matches.length === 1) updated = updated.replace(pattern, entry);
    else updated += (updated === '' || updated.endsWith('\n') ? '' : eol) + entry + eol;
  }
  if (updated === text) return false;
  if (Buffer.byteLength(updated) > 65536) throw new Error('The extended environment exceeds 64 KiB.');
  const temporary = join(dirname(target), `.${basename(target)}.projection-${randomBytes(12).toString('hex')}`);
  let created = false;
  try {
    const output = await open(temporary, 'wx', 0o600);
    created = true;
    try {
      await output.writeFile(updated, 'utf8');
      await output.sync();
    } finally {
      await output.close();
    }
    if (!sameFile(before, await lstat(target, { bigint: true }))) {
      throw new Error('The environment changed before its atomic update.');
    }
    await rename(temporary, target);
    created = false;
  } finally {
    if (created) await unlink(temporary);
  }
  return true;
}
