const invalid = () => { throw new Error('Invalid backup release metadata.'); };
function object(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Object.keys(value).length !== keys.length
      || keys.some(key => !Object.hasOwn(value, key))) invalid();
}
function digest(value, length) {
  if (typeof value !== 'string' || value.length !== length || !/^[0-9a-f]+$/.test(value) || /^0+$/.test(value)) invalid();
  return value;
}
function repository(value) {
  if (typeof value !== 'string' || value.length > 400) invalid();
  const [registry, ...parts] = value.split('/');
  if (!registry || !/^[a-z0-9][a-z0-9.-]*(?::[1-9][0-9]{0,4})?$/.test(registry)
      || registry.split(':').length > 2 || (registry.includes(':') && Number(registry.split(':')[1]) > 65535)
      || registry.split(':')[0].length > 253
      || registry.split(':')[0].split('.').some(part => !part || part.length > 63 || part.startsWith('-') || part.endsWith('-'))
      || !parts.length || parts.some(part => !/^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(part))) invalid();
  return value;
}

function boundReleaseImage(input, expected) {
  object(expected, ['repository', 'tag', 'source_commit']);
  const revision = digest(expected.source_commit, 40);
  const repo = repository(expected.repository);
  const tag = expected.tag;
  if (typeof tag !== 'string' || tag.length > 128
      || !/^(?:(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)|sha-[0-9a-f]{40})$/.test(tag)
      || (tag.startsWith('sha-') && tag !== 'sha-' + revision)) invalid();
  if (digest(input.source_commit, 40) !== revision || typeof input.image !== 'string'
      || input.image.length > 600 || !input.image.startsWith(repo + ':' + tag + '@sha256:')) invalid();
  const imageDigest = input.image.slice((repo + ':' + tag + '@sha256:').length);
  digest(imageDigest, 64);
  return { image: input.image, source_commit: revision };
}

// Shape and binding checks only. The installer must authenticate the exact
// image against its release authority before exposing credentials to it.
export function validateBackupRelease(input, expected) {
  object(input, ['image', 'native_digest', 'source_commit']);
  const bound = boundReleaseImage(input, expected);
  return Object.freeze({ image: bound.image, native_digest: digest(input.native_digest, 64), source_commit: bound.source_commit });
}

export function validateIdentityRelease(input, expected) {
  try {
    object(input, ['image', 'source_commit']);
    return Object.freeze(boundReleaseImage(input, expected));
  } catch { throw new Error('Invalid identity release metadata.'); }
}
