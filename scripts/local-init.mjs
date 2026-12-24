import { randomBytes } from 'node:crypto';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { flows } from './identity-flows.mjs';
import { ensureProjectionCredentials } from './projection-credentials.mjs';
import { prepareProjectionDatabase } from './projection-database.mjs';
import { buildLocalIdentityImage, hybridDeploymentEnabled, prepareCompactInfrastructure, startCompactRuntime } from './compact-runtime.mjs';
import { withLocalBackupStartup } from './local-backup-startup.mjs';
import { prepareLocalPostgresNative, admitPostgresNativeDatabase } from './postgres-native-startup.mjs';
import { fileURLToPath } from 'node:url';
const root=new URL('../',import.meta.url),local=new URL('.local/generated/',root),envPath=new URL('.env',root);
if (!process.argv.includes('--start') && process.argv.some(value => ['--backup-bootstrap', '--trust-local-backup-image', '--identity-install'].includes(value))) {
  throw new Error('Local backup startup options require --start.');
}
async function startIfRequested() {
  if (!process.argv.includes('--start')) return;
  const composeArgs = ['--project-directory', fileURLToPath(root), '-f', fileURLToPath(new URL('compose.yaml', root)), '-f', fileURLToPath(new URL('compose.compact.yaml', root))];
  if (hybridDeploymentEnabled(await readFile(envPath, 'utf8'))) {
    composeArgs.push('-f', fileURLToPath(new URL('compose.hybrid.yaml', root)));
  }
  const historical = process.argv.includes('--historical') ? ['historical-worker', 'historical-maintenance', 'identity-maintenance'] : [];
  if (historical.length) composeArgs.push('-f', fileURLToPath(new URL('compose.historical.yaml', root)));
  await withLocalBackupStartup({ composeArgs, directory: fileURLToPath(local), start: async ({ composeArgs, run, startupLock }) => {
    const identityImage = buildLocalIdentityImage({ composeArgs, run });
    const native = await prepareLocalPostgresNative({ composeArgs, run, startupLock });
    composeArgs = native.composeArgs;
    await prepareProjectionDatabase({ composeArgs, run, role: 'milvago_projector', database: 'milvago', secretVariable: 'PROJECTOR_PASSWORD', consumers: ['application', 'maintenance', 'projector', 'partitions', 'migrate', ...(historical.length ? ['schema-migrate', ...historical] : [])] });
    await admitPostgresNativeDatabase({ ...native, run, database: 'milvago', migrationRole: 'milvago_migration',
      runtimeRole: 'milvago_runtime', projectorRole: 'milvago_projector' });
    await prepareCompactInfrastructure({ composeArgs, run, startupLock, identityImage,
      identityMode: !existing || process.argv.includes('--identity-install') ? 'install' : 'check' });
    startCompactRuntime({ composeArgs, run, services: ['application', 'maintenance', 'projector', 'partitions', 'mail', ...historical] });
  } });
}
await mkdir(local,{recursive:true});
let existing = false;
try { await access(envPath); existing = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
if (existing) {
  await ensureProjectionCredentials(envPath, ['DB_PROJECTOR_PASSWORD', 'IDENTITY_DB_ADMIN_PASSWORD', 'MILVAGO_IDENTITY_INSTANCE']);
  console.log('Existing local configuration preserved; projection credential ensured.');
  await startIfRequested();
  process.exit(0);
}
const secret=()=>randomBytes(32).toString('hex');
const env={DB_ADMIN_PASSWORD:secret(),DB_RUNTIME_PASSWORD:secret(),DB_MIGRATION_PASSWORD:secret(),DB_PROJECTOR_PASSWORD:secret(),IDENTITY_DB_PASSWORD:secret(),IDENTITY_DB_ADMIN_PASSWORD:secret(),MILVAGO_IDENTITY_INSTANCE:secret(),IDENTITY_ADMIN_PASSWORD:secret(),OIDC_CLIENT_SECRET:secret(),OIDC_ADMIN_CLIENT_SECRET:secret(),SESSION_KEY:randomBytes(32).toString('base64'),CONTENT_KEYS:'1:'+randomBytes(32).toString('base64'),POLICY_SIGNING_KEY:randomBytes(32).toString('base64'),MILVAGO_EDITION:'community',MILVAGO_SETUP_TOKEN:randomBytes(32).toString('base64url')};
const realm={...flows(),realm:'milvago',enabled:true,displayName:'Milvago',loginTheme:'milvago',emailTheme:'milvago',registrationAllowed:false,verifyEmail:true,resetPasswordAllowed:true,rememberMe:false,sslRequired:'external',bruteForceProtected:true,passwordPolicy:'length(12) and maxLength(128) and notUsername and notEmail',internationalizationEnabled:true,supportedLocales:['fr','en','es','pt-BR'],defaultLocale:'en',smtpServer:{host:'mail',port:'1025',from:'no-reply@milvago.test',fromDisplayName:'Milvago',auth:'false',ssl:'false',starttls:'false'},clients:[{clientId:'milvago-console',name:'Milvago',enabled:true,protocol:'openid-connect',publicClient:false,secret:env.OIDC_CLIENT_SECRET,standardFlowEnabled:true,directAccessGrantsEnabled:false,redirectUris:['http://localhost:4020/auth/callback'],webOrigins:['http://localhost:4020'],attributes:{'pkce.code.challenge.method':'S256','post.logout.redirect.uris':'http://localhost:4020/*'},defaultClientScopes:['basic','profile','email','roles','acr']},{clientId:'milvago-management',enabled:true,protocol:'openid-connect',publicClient:false,secret:env.OIDC_ADMIN_CLIENT_SECRET,serviceAccountsEnabled:true,standardFlowEnabled:false,defaultClientScopes:['basic','roles','kc-admin-api'],directAccessGrantsEnabled:false}],users:[{username:'service-account-milvago-management',enabled:true,serviceAccountClientId:'milvago-management',clientRoles:{'realm-management':['manage-users','query-users','view-users','manage-realm','view-realm','manage-clients','view-clients','manage-identity-providers','view-identity-providers']}}]};
await writeFile(new URL('realm.json',local),JSON.stringify(realm,null,2),{mode:0o600,flag:'wx'});await writeFile(envPath,Object.entries(env).map(([key,value])=>key+'='+value).join('\n')+'\n',{mode:0o600,flag:'wx'});console.log('Fresh Community configuration generated. Start the stack, open the console and enter MILVAGO_SETUP_TOKEN from .env to create the first administrator.');
await startIfRequested();
