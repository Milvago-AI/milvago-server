CREATE OR REPLACE FUNCTION public.request_identity_erasure(tenant uuid,subject_key uuid)
RETURNS uuid LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $request$
DECLARE result uuid;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode='ExclusiveLock' AND l.objsubid=1
 AND l.classid=((hashtextextended('milvago-barrier:'||tenant::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||tenant::text,0)&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity erasure requires its exclusive privacy guard';
 END IF;
 PERFORM 1 FROM public.collaborators WHERE organization_id=tenant AND id=subject_key FOR KEY SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity erasure subject unavailable'; END IF;
 INSERT INTO public.conversation_erasure_jobs
 (organization_id,subject_id,job_id,phase,lease_id,lease_until,revision,fact_count,reference_count,pass_count,created_at,updated_at)
 VALUES(tenant,subject_key,gen_random_uuid(),'shadow','00000000-0000-0000-0000-000000000000','1970-01-01 UTC',1,0,0,0,clock_timestamp(),clock_timestamp())
 ON CONFLICT(organization_id,subject_id) DO UPDATE SET subject_id=excluded.subject_id RETURNING job_id INTO result;
 IF to_regclass('public.historical_jobs') IS NOT NULL THEN
  PERFORM public.invalidate_historical_jobs_for_erasure(tenant);
 END IF;
 RETURN result;
END $request$;
REVOKE ALL ON FUNCTION public.request_identity_erasure(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.identity_erasure_status(tenant uuid,subject_key uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $status$
DECLARE result jsonb;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 SELECT jsonb_build_object('job_id',job_id,'status','pending',
 'step',CASE phase WHEN 'shadow' THEN 'events' WHEN 'other_artifacts' THEN 'associated_data' ELSE 'verification' END,
 'facts_removed',fact_count,'references_removed',reference_count,'passes',pass_count,
 'created_at',created_at,'updated_at',updated_at)
 INTO result FROM public.conversation_erasure_jobs WHERE organization_id=tenant AND subject_id=subject_key;
 RETURN result;
END $status$;
REVOKE ALL ON FUNCTION public.identity_erasure_status(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.identity_erasure_pending(tenant uuid,subject_key uuid)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $pending$
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 RETURN EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=tenant AND subject_id=subject_key);
END $pending$;
REVOKE ALL ON FUNCTION public.identity_erasure_pending(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.purge_expired_identity_bindings(tenant uuid,maximum integer)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $purge$
DECLARE removed bigint; cutoff timestamptz:=clock_timestamp();
BEGIN
 IF maximum NOT BETWEEN 1 AND 5000 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid expired binding batch'; END IF;
 PERFORM public.require_identity_binding_context(tenant);
 WITH due AS MATERIALIZED (
 SELECT device_id FROM public.device_collaborators WHERE organization_id=tenant AND expires_at<=cutoff
 LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.device_collaborators d USING due WHERE d.organization_id=tenant AND d.device_id=due.device_id;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN removed;
END $purge$;
REVOKE ALL ON FUNCTION public.purge_expired_identity_bindings(uuid,integer) FROM PUBLIC;

CREATE TABLE IF NOT EXISTS public.identity_subject_gc_cursor (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 subject_id uuid NOT NULL,
 cursor_set boolean NOT NULL,
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at))
);
ALTER TABLE public.identity_subject_gc_cursor ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_subject_gc_cursor FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_subject_gc_cursor;
CREATE POLICY tenant ON public.identity_subject_gc_cursor
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_subject_gc_cursor FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.purge_unreferenced_identity_subjects(tenant uuid,identity_days integer,maximum integer)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $subjects$
DECLARE removed bigint; cutoff timestamptz:=clock_timestamp(); after_id uuid; has_cursor boolean; selected_ids uuid[];
BEGIN
 IF identity_days NOT BETWEEN 7 AND 1095 OR maximum NOT BETWEEN 1 AND 5000 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity subject batch';
 END IF;
 PERFORM public.require_identity_binding_context(tenant);
 IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode='ExclusiveLock' AND l.objsubid=1
 AND l.classid=((hashtextextended('milvago-barrier:'||tenant::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||tenant::text,0)&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity subject purge requires its exclusive privacy guard';
 END IF;
 INSERT INTO public.identity_subject_gc_cursor VALUES(tenant,'00000000-0000-0000-0000-000000000000',false,cutoff)
 ON CONFLICT(organization_id) DO NOTHING;
 SELECT subject_id,cursor_set INTO after_id,has_cursor FROM public.identity_subject_gc_cursor WHERE organization_id=tenant FOR UPDATE;
 -- Seek over the primary key before probing references: a retained subject must
 -- neither expand this pass nor starve the identities which follow it.
 IF has_cursor THEN
  SELECT array_agg(id ORDER BY id) INTO selected_ids FROM (
   SELECT id FROM public.collaborators WHERE organization_id=tenant AND id>after_id ORDER BY id LIMIT maximum) c;
 ELSE
  SELECT array_agg(id ORDER BY id) INTO selected_ids FROM (
   SELECT id FROM public.collaborators WHERE organization_id=tenant ORDER BY id LIMIT maximum) c;
 END IF;
 UPDATE public.identity_subject_gc_cursor SET subject_id=coalesce(selected_ids[cardinality(selected_ids)],'00000000-0000-0000-0000-000000000000'),
 cursor_set=selected_ids IS NOT NULL,updated_at=cutoff WHERE organization_id=tenant;
 WITH candidates AS MATERIALIZED (
 SELECT s.id FROM public.collaborators s WHERE s.organization_id=tenant
 AND s.id=ANY(selected_ids)
 AND s.last_associated_at<cutoff-identity_days*interval '24 hours'
 ORDER BY s.id FOR UPDATE OF s SKIP LOCKED), due AS MATERIALIZED (
 SELECT c.id FROM candidates c
 WHERE NOT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j WHERE j.organization_id=tenant AND j.subject_id=c.id)
 AND NOT EXISTS(SELECT 1 FROM public.identity_binding_windows w WHERE w.organization_id=tenant AND w.subject_id=c.id AND w.subject_present AND NOT w.erased)
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators d WHERE d.organization_id=tenant AND d.collaborator_id=c.id)
 AND NOT EXISTS(SELECT 1 FROM public.identity_reveals r WHERE r.organization_id=tenant AND r.collaborator_id=c.id)
 AND NOT EXISTS(SELECT 1 FROM public.subject_views v WHERE v.organization_id=tenant AND v.subject=c.id::text)
 AND NOT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=tenant AND e.collaborator_id=c.id)
 AND NOT EXISTS(SELECT 1 FROM public.discovery_observations o WHERE o.organization_id=tenant AND o.subject_id=c.id))
 DELETE FROM public.collaborators s USING due WHERE s.organization_id=tenant AND s.id=due.id;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN removed;
END $subjects$;
REVOKE ALL ON FUNCTION public.purge_unreferenced_identity_subjects(uuid,integer,integer) FROM PUBLIC;
