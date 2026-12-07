const message = 'PostgreSQL native startup is unavailable; keep traffic closed.';
const fail = () => { throw new Error(message); };
const cid = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const nativeTarget = '/opt/milvago/postgres/extension';
const volumeKey = 'postgres-native-support';

export function verifyPostgresNativeModel(model, support, project = model.name) {
  if (typeof project !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(project)
      || model.name !== project || support?.completed !== true || !cid(support.bundleDigest)
      || support.volume !== project + '_postgres_native_' + support.bundleDigest) fail();
  const volume = model.volumes?.[volumeKey], mounts = model.services?.database?.volumes;
  if (!volume || volume.external !== true || volume.name !== support.volume || volume.driver_opts
      || volume.driver && volume.driver !== 'local' || !Array.isArray(mounts)) fail();
  const overlapping = mounts.filter(value => value.target === nativeTarget || nativeTarget.startsWith(value.target + '/')
    || value.target.startsWith(nativeTarget + '/'));
  if (overlapping.length !== 1 || overlapping[0].type !== 'volume' || overlapping[0].source !== volumeKey
      || overlapping[0].target !== nativeTarget || overlapping[0].read_only !== true
      || overlapping[0].volume?.nocopy !== true || overlapping[0].volume?.subpath) fail();
  // A second writable mount, including an alias under another volume key,
  // would let a compromised service replace code loaded by PostgreSQL.
  for (const [name, service] of Object.entries(model.services)) {
    for (const mount of service.volumes ?? []) {
      if (mount.type === 'volume' && (mount.source === volumeKey || model.volumes[mount.source]?.name === support.volume)
          && (name !== 'database' || mount !== overlapping[0])) fail();
    }
  }
  return true;
}

export function verifyPostgresNativeDatabaseContainer(row, { project, image, container, support }) {
  if (typeof project !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(project)
      || !cid(container) || typeof image !== 'string' || !image.startsWith('sha256:') || !cid(image.slice(7))
      || support?.completed !== true || !cid(support.bundleDigest)
      || support.volume !== project + '_postgres_native_' + support.bundleDigest) fail();
  if (row.Id !== container || row.Image !== image || row.Config?.Labels?.['com.docker.compose.project'] !== project
      || row.Config.Labels['com.docker.compose.service'] !== 'database' || !row.State?.Running || row.State.Pid <= 0
      || row.State.Paused || row.State.Restarting || !Array.isArray(row.Mounts)) fail();
  const mounts = row.Mounts.filter(value => value.Destination === nativeTarget || nativeTarget.startsWith(value.Destination + '/')
    || value.Destination.startsWith(nativeTarget + '/'));
  if (mounts.length !== 1 || mounts[0].Destination !== nativeTarget || mounts[0].Type !== 'volume'
      || mounts[0].Name !== support.volume || mounts[0].Driver !== 'local' || mounts[0].RW !== false
      || row.Mounts.filter(value => value.Type === 'volume' && value.Name === support.volume).length !== 1) fail();
  return true;
}
