export const installationSchemaCeiling = 2026110563;
const prefix = 'MILVAGO-DATABASE-SCHEMA/1 ';
const unavailable = () => { throw Error('Database schema classification is unavailable; preserve the installation and retry safely.'); };

// Owned application markers allow a schema job to inspect and resume the real
// migrations. They prove neither full readiness nor current recovery authority.
export function parseInstallationDatabaseSchema(bytes) {
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > 96) unavailable();
    const frame = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (frame === prefix + 'empty\n') return Object.freeze({ state: 'empty' });
    const match = /^MILVAGO-DATABASE-SCHEMA\/1 recognized ([1-9][0-9]{0,9})\n$/.exec(frame);
    if (!match || match[0] !== frame) unavailable();
    const version = Number(match[1]);
    if (version < 2 || version > installationSchemaCeiling) unavailable();
    return Object.freeze({ state: 'recognized', version });
  } catch { unavailable(); }
}
import { pathToFileURL } from 'node:url';


if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 2) unavailable();
    const chunks=[];let size=0;
    for await (const chunk of process.stdin) {
      size+=chunk.length;if(size>96) unavailable();chunks.push(chunk);
    }
    process.stdout.write(JSON.stringify(parseInstallationDatabaseSchema(Buffer.concat(chunks,size)))+'\n');
  } catch {
    process.stderr.write('Database schema classification is unavailable.\n');process.exitCode=1;
  }
}
