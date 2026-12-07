import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { independentIdentityModel } from './identity-storage-test-fixtures.mjs';
import { identityJobPlan } from './identity-storage-job.mjs';
import { planIdentityStorageInstallation as plan, verifyIdentityStorageInstallation as verify,
  identityStorageInstallationInput as input } from './identity-storage-admission.mjs';

const refused = error => error.message === 'Identity storage admission failed; keep traffic closed.';
function fixture(mode = 'check') {
  const model = independentIdentityModel(), installationId = 'c'.repeat(32), image = 'sha256:'+'e'.repeat(64);
  const reference = 'registry.example.test/project/identity:sha-'+'a'.repeat(40)+'@sha256:'+'9'.repeat(64);
  const expected = {image,reference,mode,project:model.name,installationId,installationDirectory:'/opt/fixture'};
  model.networks = {default:{name:model.name+'_default'}};
  for(const name of ['database','identity-database','identity-storage','identity-storage-install']) model.services[name].networks={default:null};
  for(const [service,operation] of [['identity-storage','check'],['identity-storage-install','install']]) {
    Object.assign(model.services[service],{image:reference,memswap_limit:268435456,
      container_name:'mve-identity-storage-'+installationId+'-'+operation,
      labels:{'ai.milvago.installation.id':installationId,'ai.milvago.install.owner':installationId}});
  }
  model.volumes['identity-state'].labels={'ai.milvago.installation.id':installationId};
  const job=identityJobPlan(JSON.stringify(model),mode,image),planned=plan(model,expected),bound={...expected,modelSha256:planned.modelSha256};
  const row={Id:'f'.repeat(64),Image:image,Name:'/'+planned.name,
    Config:{User:'65532:65532',Labels:{'ai.milvago.installation.id':installationId,'ai.milvago.install.owner':installationId,
      'com.docker.compose.project':expected.project,'com.docker.compose.service':planned.service,'com.docker.compose.project.working_dir':'/opt/fixture'},
      Env:['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt',
        'HOME=/nonexistent','TMPDIR=/scratch',...job.environment],
      Entrypoint:['/usr/local/bin/node','/usr/local/lib/milvago/identity-storage-controller.mjs'],Cmd:[mode],OpenStdin:true,StdinOnce:false,Tty:false},
    HostConfig:{Privileged:false,ReadonlyRootfs:true,CapDrop:['ALL'],CapAdd:null,SecurityOpt:['no-new-privileges:true'],
      LogConfig:{Type:'none'},RestartPolicy:{Name:'no',MaximumRetryCount:0},NetworkMode:planned.network,NanoCpus:1000000000,
      Memory:268435456,MemorySwap:268435456,PidsLimit:64,AutoRemove:false,PublishAllPorts:false,
      PortBindings:{},Binds:[planned.volume+':/state:rw'],Devices:[],DeviceRequests:null,VolumesFrom:null,PidMode:'',IpcMode:'private',UTSMode:'',CgroupnsMode:'private',ExtraHosts:null,
      Tmpfs:{'/scratch':'rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700'},
      Ulimits:[{Name:'core',Soft:0,Hard:0},{Name:'fsize',Soft:1048576,Hard:1048576}]},
    Mounts:[{Type:'volume',Name:planned.volume,Destination:'/state',RW:true}],
    State:{Running:false,Pid:0,Restarting:false,Paused:false,Dead:false,OOMKilled:false,Status:'created',ExitCode:0,Error:''},
    NetworkSettings:{Networks:{[planned.network]:{}}}};
  const volume={Name:planned.volume,Driver:'local',Scope:'local',Options:null,Labels:{'com.docker.compose.project':expected.project,
    'com.docker.compose.volume':job.volumeKey,'ai.milvago.installation.id':installationId}};
  return {model,expected,bound,planned,row,volume,packet:{model,containers:[row],volumes:[volume]}};
}

for(const mode of ['check','install']) test(mode+' binds the stopped and completed container before accepting private input',()=>{
  const f=fixture(mode),before=structuredClone(f);
  assert.deepEqual(verify(f.packet,f.bound,'created'),{id:f.row.Id,completed:false});
  const frame=JSON.parse(input(f.model,f.bound));assert.equal(frame.instance,f.planned.instance);
  assert.equal(new URL(frame.source_url).password,'b'.repeat(64));
  assert.ok(!JSON.stringify(f.planned).includes('b'.repeat(64)));
  assert.deepEqual(f,before);
  f.row.State.Status='exited';assert.deepEqual(verify(f.packet,f.bound,'completed'),{id:f.row.Id,completed:true});
  assert.throws(()=>verify(f.packet,f.bound,'created'),refused);
});

test('plan rejects missing names, mutable images and foreign installation boundaries',()=>{
  for(const mutate of [f=>{f.expected.reference='identity:latest';},f=>{f.expected.installationId='0'.repeat(32);},
    f=>{f.expected.installationDirectory='/opt/../foreign';},f=>{f.expected.project='foreign';},
    f=>{f.model.services['identity-storage'].image=f.expected.reference='registry.example.test/identity@sha256:'+'0'.repeat(64);},
    f=>{delete f.model.services['identity-storage'].container_name;},f=>{f.model.services['identity-storage'].build={context:'.'};},
    f=>{f.model.volumes['identity-state'].labels['ai.milvago.installation.id']='f'.repeat(32);},
    f=>{f.model.networks.default.name='foreign-network';},f=>{f.expected.extra=true;}]) {
    const f=fixture();mutate(f);assert.throws(()=>plan(f.model,f.expected),refused);
  }
});

test('private frame and verification reject configuration drift after plan admission',()=>{
  for(const mutate of [f=>{f.model.services.database.environment.POSTGRES_PASSWORD='f'.repeat(64);},
    f=>{f.bound.modelSha256='0'.repeat(64);},f=>{f.bound.installationDirectory='/opt/foreign';},
    f=>{f.model.services['identity-storage'].environment.MILVAGO_IDENTITY_INSTANCE='e'.repeat(64);}]) {
    const f=fixture();mutate(f);
    assert.throws(()=>verify(f.packet,f.bound,'created'),refused);
    assert.throws(()=>input(f.model,f.bound),refused);
  }
});

test('actual Docker configuration refuses foreign owners, mounts, unlimited resources and active processes',()=>{
  for(const mutate of [f=>{f.row.Config.Labels['ai.milvago.install.owner']='e'.repeat(32);},
    f=>{f.row.Name='/foreign';},f=>{f.volume.Driver='nfs';},f=>{f.volume.Options={device:'/host'};},
    f=>{f.volume.Labels['ai.milvago.installation.id']='e'.repeat(32);},f=>{f.row.HostConfig.MemorySwap=-1;},
    f=>{f.row.HostConfig.Dns=['192.0.2.1'];},f=>{f.row.HostConfig.PublishAllPorts=true;},
    f=>{f.row.HostConfig.AutoRemove=true;},f=>{f.row.State.Paused=true;},f=>{f.row.State.Error='fixture-private';},
    f=>{f.row.Config.Env[0]='PATH=/untrusted';},f=>{f.row.Config.Env.push('PGPASSWORD=fixture-private');},
    f=>{f.row.Config.Healthcheck={Test:['CMD','foreign']};},f=>{f.row.Mounts.push({Type:'bind',Source:'/host',Destination:'/host'});},
    f=>{f.row.State.Running=true;f.row.State.Pid=1;},f=>{f.packet.containers.push(f.row);},f=>{f.packet.volumes=[];}]) {
    const f=fixture();mutate(f);assert.throws(()=>verify(f.packet,f.bound,'created'),refused);
  }
});

test('completed state is not inferred from a ready message or an exited nonzero process',()=>{
  for(const changes of [{Status:'created'},{Status:'exited',ExitCode:1},{Status:'exited',OOMKilled:true},
    {Status:'exited',Running:true,Pid:42},{Status:'exited',Restarting:true}]) {
    const f=fixture();Object.assign(f.row.State,changes);assert.throws(()=>verify(f.packet,f.bound,'completed'),refused);
  }
});

test('a root named-volume mount is admitted but a subpath, driver or copy-up substitution is refused',()=>{
  const f=fixture();f.row.HostConfig.Binds=null;
  f.row.HostConfig.Mounts=[{Type:'volume',Source:f.planned.volume,Target:'/state',ReadOnly:false,VolumeOptions:{}}];
  assert.equal(verify(f.packet,f.bound,'created').id,f.row.Id);
  for(const options of [{Subpath:'previous'}, {NoCopy:true}, {DriverConfig:{Name:'local',Options:{device:'/host'}}}, {Labels:{foreign:'owner'}}]) {
    const changed=structuredClone(f);changed.row.HostConfig.Mounts[0].VolumeOptions=options;
    assert.throws(()=>verify(changed.packet,changed.bound,'created'),refused);
  }
});

test('real CLI keeps public plans separate from the private frame and rejects malformed input statically',()=>{
  const f=fixture(),env={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:'/scratch',TMPDIR:'/scratch',
    MILVAGO_IDENTITY_STORAGE_IMAGE:f.expected.image,MILVAGO_IDENTITY_STORAGE_REFERENCE:f.expected.reference,
    MILVAGO_IDENTITY_STORAGE_MODE:f.expected.mode,MILVAGO_INSTALL_PROJECT:f.expected.project,
    MILVAGO_INSTALLATION_ID:f.expected.installationId,MILVAGO_INSTALL_DIRECTORY:f.expected.installationDirectory,
    MILVAGO_IDENTITY_STORAGE_MODEL:f.bound.modelSha256};
  const run=(mode,data)=>spawnSync(process.execPath,[new URL('identity-storage-admission.mjs',import.meta.url).pathname,mode],
    {env,input:data,encoding:'utf8',timeout:4000,maxBuffer:4096});
  const result=run('plan',JSON.stringify(f.model));assert.equal(result.status,0,result.stderr);assert.deepEqual(JSON.parse(result.stdout),f.planned);
  const coordinates=run('coordinates',JSON.stringify(f.model));assert.equal(coordinates.status,0,coordinates.stderr);
  assert.equal(coordinates.stdout,['MILVAGO-IDENTITY-STORAGE/1',f.planned.service,f.planned.name,f.planned.network,
    f.planned.volume,f.planned.instance,f.planned.modelSha256].join('\n')+'\n');
  assert.ok(!coordinates.stdout.includes('b'.repeat(64))&&!coordinates.stdout.includes('postgresql://'));
  const secret=run('input',JSON.stringify(f.model));assert.equal(secret.status,0,secret.stderr);assert.deepEqual(Buffer.from(secret.stdout),input(f.model,f.bound));
  const checked=run('created',JSON.stringify(f.packet));assert.equal(checked.status,0,checked.stderr);assert.equal(JSON.parse(checked.stdout).id,f.row.Id);
  for(const bytes of [Buffer.from([137,80,78,71]),Buffer.from([255]),Buffer.alloc(1048577),'[]','null','{}','{"model":"fixture-private"}']) {
    const result=run('created',bytes);assert.equal(result.status,1);assert.equal(result.stdout,'');assert.equal(result.stderr,'Identity storage admission failed; keep traffic closed.\n');
  }
});
