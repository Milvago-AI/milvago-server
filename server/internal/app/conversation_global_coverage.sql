CREATE OR REPLACE FUNCTION public.certify_conversation_global_coverage(tenant uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $certify$
DECLARE from_day timestamptz; to_day timestamptz; ready_before timestamptz; pending_at timestamptz; route_barrier timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global coverage organization scope mismatch';
 END IF;
 IF NOT public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global coverage coordinator missing';
 END IF;
 SELECT b.covered_from,b.covered_to INTO from_day,to_day FROM public.conversation_global_source_bounds(tenant) b;
 IF EXISTS(SELECT 1 FROM generate_series(from_day,to_day-interval '24 hours',interval '24 hours') d(day)
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills b WHERE b.organization_id=tenant AND b.model='conversation_global_v3'
 AND b.day=(d.day AT TIME ZONE 'UTC')::date AND b.completed AND b.enumeration='device_hours_routes_v1')) THEN RETURN false; END IF;
 -- Establish this publication fence once. Moving it forward on every poll
 -- would make initial certification depend on a gap in continuous ingestion.
 INSERT INTO public.readmodel_conversation_global_bootstrap AS existing(organization_id,covered_from,covered_to,barrier_at)
 SELECT tenant,from_day,to_day,clock_timestamp()
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_bootstrap b WHERE b.organization_id=tenant AND b.covered_from<=from_day AND b.covered_to>=to_day)
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=least(existing.covered_from,excluded.covered_from),
 covered_to=greatest(existing.covered_to,excluded.covered_to),barrier_at=excluded.barrier_at
 WHERE existing.covered_from>excluded.covered_from OR existing.covered_to<excluded.covered_to;
 SELECT b.barrier_at INTO ready_before FROM public.readmodel_conversation_global_bootstrap b WHERE b.organization_id=tenant;
 SELECT w.queued_at INTO pending_at FROM public.readmodel_work w
 WHERE w.organization_id=tenant AND w.family='shadow' AND w.device_scoped AND (w.dirty_models&2)=2 AND w.queued_at<=ready_before
 ORDER BY w.queued_at,w.device_id,w.bucket_start LIMIT 1;
 IF pending_at IS NOT NULL THEN RETURN false; END IF;
 -- Keep the certified lower bound until physical retirement. Empty older days
 -- remain harmless; sliding it daily would silently ignore surviving grace data.
 INSERT INTO public.readmodel_conversation_global_coverage AS existing(organization_id,covered_from,covered_to,enumeration)
 SELECT tenant,b.covered_from,b.covered_to,'device_hours_v3' FROM public.readmodel_conversation_global_bootstrap b WHERE b.organization_id=tenant
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_coverage c WHERE c.organization_id=tenant AND c.covered_from<=b.covered_from AND c.covered_to>=b.covered_to)
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=least(existing.covered_from,excluded.covered_from),covered_to=greatest(existing.covered_to,excluded.covered_to)
 WHERE existing.covered_from>excluded.covered_from OR existing.covered_to<excluded.covered_to;
 -- An upgraded global fence may predate the routing census. The final census
 -- checkpoint supplies a fixed routing fence; later ingestion uses the dirty
 -- overlay and cannot postpone certification indefinitely.
 SELECT max(b.updated_at) INTO route_barrier FROM public.readmodel_backfills b
 WHERE b.organization_id=tenant AND b.model='conversation_global_v3'
 AND b.completed AND b.enumeration='device_hours_routes_v1';
 INSERT INTO public.readmodel_conversation_routes_coverage AS existing(organization_id,covered_from,covered_to)
 SELECT tenant,least(from_day,date_trunc('day',statement_timestamp(),'UTC')-interval '1095 days'),
 greatest(to_day,date_trunc('day',statement_timestamp(),'UTC')+interval '48 hours')
 -- Unscoped rebuild markers are rejected by the reader before any model use.
 WHERE route_barrier IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant
  AND w.family='shadow' AND w.device_scoped AND (w.dirty_models&2)=2 AND w.queued_at<=route_barrier)
 ON CONFLICT(organization_id) DO UPDATE SET covered_from=least(existing.covered_from,excluded.covered_from),
 covered_to=greatest(existing.covered_to,excluded.covered_to)
 WHERE existing.covered_from>excluded.covered_from OR existing.covered_to<excluded.covered_to;
 RETURN true;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation coverage certification failed';
END $certify$;
REVOKE ALL ON FUNCTION public.certify_conversation_global_coverage(uuid) FROM PUBLIC;
