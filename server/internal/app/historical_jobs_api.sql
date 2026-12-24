-- These entries only authorize the SQL boundary. The API must also resolve
-- current effective privacy, retention floors and erasure state before using
-- the supplied authority hash or decrypting/returning any plaintext.
CREATE FUNCTION public.historical_job_actor(tenant uuid,session_digest bytea,family_name text,with_content boolean,with_identity boolean)
RETURNS uuid LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $actor$
DECLARE actor uuid; privileges text[]; needed text; fresh boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid OR octet_length(session_digest)<>32
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode IN('ShareLock','ExclusiveLock') AND l.objsubid=1 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND l.classid=((hashtextextended('milvago-barrier:'||tenant::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||tenant::text,0)&4294967295)::oid) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job actor unavailable';
 END IF;
 SELECT s.user_id,coalesce(s.mfa AND s.mfa_verified_at>statement_timestamp()-interval '5 minutes'
 AND s.mfa_verified_at<=statement_timestamp()+interval '30 seconds',false) INTO actor,fresh
 FROM public.sessions s WHERE s.token_hash=session_digest AND s.organization_id=tenant
 AND s.expires_at>statement_timestamp() AND s.identity_expires_at>statement_timestamp();
 IF actor IS NULL THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job actor unavailable'; END IF;
 needed:=CASE family_name WHEN 'events' THEN 'events.read' WHEN 'conversations' THEN 'conversations.read'
 WHEN 'inventory' THEN 'policy.manage' WHEN 'health' THEN 'policy.manage' WHEN 'discovery' THEN 'discovery.read'
 WHEN 'dlp' THEN 'dlp.decisions.read' WHEN 'audit' THEN 'audit.read' ELSE NULL END;
 IF needed IS NULL OR (with_content AND family_name NOT IN('events','conversations','dlp')) OR (with_identity AND family_name='health') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job scope unavailable';
 END IF;
 SELECT a.permissions INTO privileges FROM public.effective_access(actor,tenant) a;
 IF privileges IS NULL OR NOT coalesce('history.query'=ANY(privileges),false) OR NOT coalesce(needed=ANY(privileges),false) OR (with_content AND NOT coalesce('content.read'=ANY(privileges),false))
 OR (with_identity AND NOT coalesce('identity.reveal'=ANY(privileges),false)) OR ((with_content OR with_identity) AND NOT fresh) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job permission unavailable';
 END IF;
 RETURN actor;
END $actor$;

CREATE FUNCTION public.prepare_historical_job(tenant uuid,job_key uuid,key_name text,authority_hash text,created timestamptz,
 request_data bytea,reservation bigint,family_name text,from_at timestamptz,until_at timestamptz,
 with_content boolean,with_identity boolean,session_digest bytea)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $prepare$
DECLARE actor uuid; budget public.historical_budget%ROWTYPE; old public.historical_jobs%ROWTYPE;
 org_count bigint; org_size bigint; actor_count bigint; actor_size bigint;
BEGIN
 actor:=public.historical_job_actor(tenant,session_digest,family_name,with_content,with_identity);
 IF key_name !~ '^[0-9a-f]{32}$' OR authority_hash !~ '^[0-9a-f]{64}$' OR NOT isfinite(created)
 OR created>clock_timestamp() OR created<clock_timestamp()-interval '1 minute'
 OR created<'1970-01-01 UTC'::timestamptz OR octet_length(request_data) NOT BETWEEN 29 AND 32796
 OR reservation<octet_length(request_data) OR reservation>68719476736
 OR NOT isfinite(from_at) OR NOT isfinite(until_at) OR from_at<'1970-01-01 UTC'::timestamptz
 OR from_at>=until_at OR until_at>created OR until_at-from_at>interval '1095 days' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical job request';
 END IF;
 SELECT * INTO STRICT budget FROM public.historical_budget WHERE singleton FOR UPDATE;
 SELECT * INTO old FROM public.historical_jobs WHERE organization_id=tenant AND job_id=job_key;
 IF FOUND THEN
  IF old.actor_id<>actor OR old.key_id<>key_name OR old.authority<>authority_hash OR old.created_at<>created
  OR old.request_cipher<>request_data OR old.reserved_bytes<>reservation OR old.family<>family_name
  OR old.query_from<>from_at OR old.query_until<>until_at OR old.include_content<>with_content OR old.include_identity<>with_identity THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='historical job request conflicts';
  END IF;
  RETURN;
 END IF;
 SELECT count(*),coalesce(sum(reserved_bytes),0),count(*) FILTER(WHERE actor_id=actor),coalesce(sum(reserved_bytes) FILTER(WHERE actor_id=actor),0)
 INTO org_count,org_size,actor_count,actor_size FROM public.historical_jobs WHERE organization_id=tenant;
 IF budget.reserved_jobs>=budget.max_jobs OR budget.reserved_bytes>budget.max_bytes-reservation
 OR org_count>=budget.org_jobs OR org_size>budget.org_bytes-reservation
 OR actor_count>=budget.actor_jobs OR actor_size>budget.actor_bytes-reservation THEN
  RAISE EXCEPTION USING ERRCODE='53300',CONSTRAINT='milvago_history_quota',MESSAGE='historical job quota exhausted';
 END IF;
 INSERT INTO public.historical_tenants VALUES(tenant) ON CONFLICT(organization_id) DO NOTHING;
 INSERT INTO public.historical_jobs VALUES(tenant,job_key,actor,key_name,authority_hash,created,created+interval '24 hours',request_data,
 'queued',reservation,octet_length(request_data),0,NULL,NULL,0,family_name,from_at,until_at,with_content,with_identity,0,NULL,NULL);
 UPDATE public.historical_budget SET reserved_jobs=reserved_jobs+1,reserved_bytes=reserved_bytes+reservation WHERE singleton;
END $prepare$;

CREATE FUNCTION public.historical_job_status(tenant uuid,job_key uuid,session_digest bytea)
RETURNS jsonb LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $status$
DECLARE job public.historical_jobs%ROWTYPE; actor uuid;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical job scope unavailable';
 END IF;
 SELECT * INTO job FROM public.historical_jobs WHERE organization_id=tenant AND job_id=job_key AND expires_at>statement_timestamp();
 IF NOT FOUND THEN RETURN NULL; END IF;
 actor:=public.historical_job_actor(tenant,session_digest,job.family,job.include_content,job.include_identity);
 IF actor<>job.actor_id THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('organization',job.organization_id,'job',job.job_id,'actor',job.actor_id,'key',job.key_id,
 'authority',job.authority,'created_at',job.created_at,'expires_at',job.expires_at,'state',job.state,'pages',job.page_count,
 'family',job.family,'from',job.query_from,'until',job.query_until,'include_content',job.include_content,'include_identity',job.include_identity,
 'request_cipher',encode(job.request_cipher,'base64'));
END $status$;

CREATE FUNCTION public.historical_job_page(tenant uuid,job_key uuid,session_digest bytea,page_number integer,authority_hash text)
RETURNS bytea LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $page$
DECLARE status jsonb; result bytea;
BEGIN
 IF page_number NOT BETWEEN 0 AND 65535 OR authority_hash !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical result page';
 END IF;
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL OR status->>'state'<>'complete' OR status->>'authority'<>authority_hash THEN RETURN NULL; END IF;
 SELECT p.result_cipher INTO result FROM public.historical_pages p WHERE p.organization_id=tenant AND p.job_id=job_key AND p.page_index=page_number;
 RETURN result;
END $page$;

CREATE FUNCTION public.invalidate_historical_jobs_for_erasure(tenant uuid)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $invalidate$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode='ExclusiveLock' AND l.objsubid=1 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND l.classid=((hashtextextended('milvago-barrier:'||tenant::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||tenant::text,0)&4294967295)::oid) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical invalidation requires its exclusive privacy guard';
 END IF;
 -- Admission holds the shared privacy guard. The exclusive erasure transaction
 -- cancels every previously accepted artifact, including aggregate results which
 -- might indirectly encode the subject. Physical cleanup retains its budget.
 PERFORM 1 FROM public.historical_jobs WHERE organization_id=tenant ORDER BY job_id FOR UPDATE NOWAIT;
 UPDATE public.historical_jobs SET state='cancelled',lease_id=NULL,lease_until=NULL WHERE organization_id=tenant;
 IF EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=tenant AND state<>'cancelled') THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='historical invalidation is incomplete';
 END IF;
END $invalidate$;

CREATE FUNCTION public.cancel_historical_job(tenant uuid,job_key uuid,session_digest bytea)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $cancel$
DECLARE status jsonb;
BEGIN
 status:=public.historical_job_status(tenant,job_key,session_digest);
 IF status IS NULL THEN RETURN; END IF;
 UPDATE public.historical_jobs SET state='cancelled',lease_id=NULL,lease_until=NULL WHERE organization_id=tenant AND job_id=job_key;
END $cancel$;

REVOKE ALL ON FUNCTION public.historical_job_actor(uuid,bytea,text,boolean,boolean),
 public.prepare_historical_job(uuid,uuid,text,text,timestamptz,bytea,bigint,text,timestamptz,timestamptz,boolean,boolean,bytea),
 public.historical_job_status(uuid,uuid,bytea),public.historical_job_page(uuid,uuid,bytea,integer,text),public.cancel_historical_job(uuid,uuid,bytea),
 public.invalidate_historical_jobs_for_erasure(uuid) FROM PUBLIC;
