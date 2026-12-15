CREATE TABLE public.historical_policy_epochs (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 nonce uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 writer_xid xid8 NOT NULL CHECK(writer_xid>'0'::xid8)
);
ALTER TABLE public.historical_policy_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_policy_epochs FORCE ROW LEVEL SECURITY;
-- Opaque control counters are private global metadata, like the budget and
-- orphan directory. No runtime gets raw access or a BYPASSRLS principal.
CREATE POLICY owner_epochs ON public.historical_policy_epochs TO CURRENT_USER USING(true) WITH CHECK(true);
REVOKE ALL ON public.historical_policy_epochs FROM PUBLIC;

CREATE FUNCTION public.bump_historical_policy_epoch() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp AS $bump$
DECLARE tenant uuid;
BEGIN
 IF TG_TABLE_SCHEMA<>'public' OR TG_TABLE_NAME NOT IN('organizations','settings','privacy_settings','shadow_settings',
 'shadow_device_overrides','shadow_group_overrides','dlp_settings','discovery_settings','roles','memberships','policies','device_groups','devices') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical policy source unavailable';
 END IF;
 IF TG_TABLE_NAME='organizations' THEN
  IF TG_OP='DELETE' THEN tenant:=OLD.id; ELSE tenant:=NEW.id; END IF;
 ELSE
  IF TG_OP='DELETE' THEN tenant:=OLD.organization_id; ELSE tenant:=NEW.organization_id; END IF;
 END IF;
 IF TG_TABLE_NAME='devices' AND TG_OP='UPDATE' THEN
  IF OLD.group_id IS NOT DISTINCT FROM NEW.group_id AND OLD.status IS NOT DISTINCT FROM NEW.status THEN RETURN NEW; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant) THEN
  INSERT INTO public.historical_policy_epochs AS e(organization_id,nonce,generation,writer_xid)
  VALUES(tenant,gen_random_uuid(),1,pg_current_xact_id())
  ON CONFLICT(organization_id) DO UPDATE SET generation=e.generation+1,writer_xid=excluded.writer_xid
  WHERE e.writer_xid<>excluded.writer_xid;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $bump$;

CREATE FUNCTION public.historical_authority_scope(tenant uuid,actor uuid,family_name text,from_at timestamptz,until_at timestamptz,
 with_content boolean,with_identity boolean) RETURNS text
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $scope$
DECLARE current_org uuid:=tenant; parent uuid; chain uuid[]:='{}'; chain_index integer;
 epochs jsonb:='[]'; token uuid; revision bigint; source_writer xid8; privileges text[]; needed text;
BEGIN
 -- A transaction-local capability, not an authorization credential. Older
 -- binaries must not read encrypted selections they cannot revalidate.
 IF current_setting('milvago.historical_reader_protocol',true) IS DISTINCT FROM '1' THEN
  RETURN NULL;
 END IF;
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical authority tenant unavailable';
 END IF;
 IF NOT isfinite(from_at) OR NOT isfinite(until_at) OR from_at<'1970-01-01 UTC'::timestamptz
 OR from_at>=until_at OR until_at>statement_timestamp() OR until_at-from_at>interval '1095 days' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical authority range';
 END IF;
 WHILE current_org IS NOT NULL LOOP
  IF cardinality(chain)>=20 OR current_org=ANY(chain) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical authority ancestry unavailable';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
  AND l.mode IN('ShareLock','ExclusiveLock') AND l.objsubid=1 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
  AND l.classid=((hashtextextended('milvago-barrier:'||current_org::text,0)>>32)&4294967295)::oid
  AND l.objid=(hashtextextended('milvago-barrier:'||current_org::text,0)&4294967295)::oid) THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical authority privacy guard unavailable';
  END IF;
  PERFORM set_config('milvago.organization_id',current_org::text,true);
  SELECT parent_id INTO parent FROM public.organizations WHERE id=current_org;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical authority organization unavailable'; END IF;
  chain:=array_prepend(current_org,chain);current_org:=parent;
 END LOOP;
 -- Pin roots before descendants. History reads must not lock source rows for
 -- mutation; policy writers may already hold those rows before updating epochs.
 FOR chain_index IN 1..cardinality(chain) LOOP
  current_org:=chain[chain_index];
  PERFORM set_config('milvago.organization_id',current_org::text,true);
  SELECT parent_id INTO parent FROM public.organizations WHERE id=current_org FOR SHARE NOWAIT;
  IF NOT FOUND OR parent IS DISTINCT FROM (CASE WHEN chain_index=1 THEN NULL::uuid ELSE chain[chain_index-1] END) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical authority ancestry changed';
  END IF;
  SELECT e.nonce,e.generation,e.writer_xid INTO token,revision,source_writer FROM public.historical_policy_epochs e WHERE e.organization_id=current_org FOR SHARE NOWAIT;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical authority coverage unavailable'; END IF;
  IF source_writer=pg_current_xact_id_if_assigned() THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical authority requires a separate policy transaction';
  END IF;
  epochs:=epochs||jsonb_build_array(jsonb_build_array(current_org,token,revision));
 END LOOP;
 PERFORM set_config('milvago.organization_id',tenant::text,true);
 -- Worker authority uses current intrinsic rights, never a fabricated browser
 -- session or an MFA timestamp carried forward by the background process.
 needed:=CASE family_name WHEN 'events' THEN 'events.read' WHEN 'conversations' THEN 'conversations.read'
 WHEN 'inventory' THEN 'policy.manage' WHEN 'health' THEN 'policy.manage' WHEN 'discovery' THEN 'discovery.read'
 WHEN 'dlp' THEN 'dlp.decisions.read' WHEN 'audit' THEN 'audit.read' ELSE NULL END;
 IF needed IS NULL OR (with_content AND family_name NOT IN('events','conversations','dlp')) OR (with_identity AND family_name='health') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical authority scope unavailable';
 END IF;
 SELECT ARRAY(SELECT DISTINCT value FROM unnest(a.permissions) value WHERE value IS NOT NULL ORDER BY value)
 INTO privileges FROM public.effective_access(actor,tenant) a;
 IF privileges IS NULL OR NOT coalesce('history.query'=ANY(privileges),false) OR NOT coalesce(needed=ANY(privileges),false)
 OR (with_content AND NOT coalesce('content.read'=ANY(privileges),false))
 OR (with_identity AND NOT coalesce('identity.reveal'=ANY(privileges),false)) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical authority permission unavailable';
 END IF;
 RETURN encode(sha256(convert_to('milvago/history/authority/v1','UTF8')||decode('00','hex')||
 convert_to(jsonb_build_object('v',1,'organization',tenant,'actor',actor,'family',family_name,
 'from_us',(extract(epoch FROM from_at)*1000000)::bigint,'until_us',(extract(epoch FROM until_at)*1000000)::bigint,
 'content',with_content,'identity',with_identity,'permissions',privileges,'epochs',epochs)::text,'UTF8')),'hex');
END $scope$;

CREATE FUNCTION public.historical_job_authority(tenant uuid,session_digest bytea,family_name text,from_at timestamptz,until_at timestamptz,
 with_content boolean,with_identity boolean) RETURNS text
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $authority$
DECLARE actor uuid; stamp text;
BEGIN
 actor:=public.historical_job_actor(tenant,session_digest,family_name,with_content,with_identity);
 stamp:=public.historical_authority_scope(tenant,actor,family_name,from_at,until_at,with_content,with_identity);
 IF actor<>public.historical_job_actor(tenant,session_digest,family_name,with_content,with_identity) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job actor changed';
 END IF;
 RETURN stamp;
END $authority$;

-- The worker receives only an already accepted job and its current lease. The
-- stored scope, not caller-supplied actor or query flags, determines authority.
CREATE FUNCTION public.historical_worker_authority(tenant uuid,job_key uuid,worker_lease uuid) RETURNS text
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $worker$
DECLARE job public.historical_jobs%ROWTYPE; stamp text;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical worker tenant unavailable';
 END IF;
 SELECT * INTO job FROM public.historical_jobs WHERE organization_id=tenant AND job_id=job_key FOR UPDATE NOWAIT;
 IF NOT FOUND OR job.state<>'running' OR job.lease_id IS DISTINCT FROM worker_lease
 OR job.lease_until<=clock_timestamp() OR job.expires_at<=clock_timestamp() THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical worker lease unavailable';
 END IF;
 stamp:=public.historical_authority_scope(tenant,job.actor_id,job.family,job.query_from,job.query_until,job.include_content,job.include_identity);
 IF stamp<>job.authority OR job.lease_until<=clock_timestamp() OR job.expires_at<=clock_timestamp() THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical worker authority changed';
 END IF;
 RETURN stamp;
END $worker$;

REVOKE ALL ON FUNCTION public.bump_historical_policy_epoch(),
 public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean),
 public.historical_worker_authority(uuid,uuid,uuid),
 public.historical_job_authority(uuid,bytea,text,timestamptz,timestamptz,boolean,boolean) FROM PUBLIC;
