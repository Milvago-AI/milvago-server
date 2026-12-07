CREATE OR REPLACE FUNCTION public.publish_health_projection_hours(tenant uuid,devices uuid[],buckets timestamptz[],maximum integer)
RETURNS TABLE(reports integer,candidates bigint,completed integer)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET timezone='UTC' ROWS 1 AS $publish$
DECLARE keys jsonb; invalid boolean; expected integer; locked integer; deleted bigint; remaining bigint;
 day_start timestamptz; hour_scope record;
BEGIN
 expected:=cardinality(devices);
 IF maximum NOT BETWEEN 1 AND 48 OR expected NOT BETWEEN 1 AND 48 OR cardinality(buckets)<>expected
 OR array_ndims(devices)<>1 OR array_ndims(buckets)<>1 OR array_lower(devices,1)<>1 OR array_lower(buckets,1)<>1 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health hour batch';
 END IF;
 IF array_position(devices,NULL) IS NOT NULL OR array_position(buckets,NULL) IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health hour batch';
 END IF;
 day_start:=date_trunc('day',buckets[1],'UTC');
 IF NOT isfinite(day_start) OR EXISTS(SELECT 1 FROM unnest(buckets) b(at)
 WHERE NOT isfinite(b.at) OR b.at<>date_trunc('hour',b.at,'UTC') OR date_trunc('day',b.at,'UTC')<>day_start)
 OR (SELECT count(*) FROM(SELECT DISTINCT d,at FROM unnest(devices,buckets) b(d,at)) unique_hours)<>expected THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='health hour batch requires distinct scopes on one UTC day';
 END IF;
 PERFORM public.require_identity_binding_context(tenant);
 IF to_regclass('public.health_provider_epochs') IS NOT NULL
 OR to_regprocedure('public.require_health_provider_observation_writers()') IS NOT NULL THEN
  PERFORM public.require_health_provider_epoch_lock(tenant);
  PERFORM public.require_health_provider_observation_writers();
 END IF;
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health projection organization unavailable'; END IF;
 SELECT count(*) INTO locked FROM public.readmodel_lock_devices(tenant,ARRAY(SELECT DISTINCT d FROM unnest(devices) k(d) ORDER BY d),false);
 IF locked<>(SELECT count(DISTINCT d) FROM unnest(devices) k(d)) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health projection devices unavailable';
 END IF;
 SELECT count(*) INTO locked FROM(
 SELECT w.device_id FROM(SELECT b.device,b.at FROM unnest(devices,buckets) b(device,at) ORDER BY b.device,b.at OFFSET 0) b
 CROSS JOIN LATERAL(SELECT w.device_id FROM public.readmodel_work w
 WHERE w.organization_id=tenant AND w.device_id=b.device AND w.device_scoped AND w.family='health' AND w.bucket_start=b.at
 LIMIT 1 FOR UPDATE OF w NOWAIT) w) pinned;
 IF locked<>expected THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health projection markers unavailable'; END IF;

 -- Each selected hour contributes at most maximum opaque candidates. Only a
 -- total page of maximum reports reaches source JSON.
 -- Give every claimed hour its next report before a busy hour's second report.
 WITH page AS MATERIALIZED (
 SELECT b.device,w.report_id,w.received_at FROM unnest(devices,buckets) b(device,at)
 CROSS JOIN LATERAL(
 SELECT candidate.report_id,candidate.received_at,row_number() OVER(ORDER BY candidate.received_at,candidate.report_id) AS report_rank
 FROM(SELECT w.report_id,w.received_at FROM public.health_projection_work w
 WHERE w.organization_id=tenant AND w.device_id=b.device AND w.bucket_start=b.at
 ORDER BY w.received_at,w.report_id LIMIT maximum FOR UPDATE OF w NOWAIT) candidate) w
 ORDER BY w.report_rank,b.device,b.at,w.received_at,w.report_id LIMIT maximum)
 SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device,'id',report_id,'at',received_at) ORDER BY device,received_at,report_id),'[]')
 INTO reports,keys FROM page;
 IF pg_column_size(keys)>16384 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health batch keys exceeded their byte bound'; END IF;
 LOCK TABLE ONLY public.detector_health,public.detector_candidate_observations,public.health_projection_work IN ROW EXCLUSIVE MODE NOWAIT;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_hour_fence'
 AND tgfoid='public.queue_health_projection_hour()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=31
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_report_queue'
 AND tgfoid='public.queue_health_projection_report()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=29
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='queue_readmodel_change' AND NOT tgisinternal) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health projection producer order is unavailable';
 END IF;
 -- Look up normal dependencies on the protected relations or their columns.
 -- Confirm the referenced relation on the foreign-key constraint itself.
 IF EXISTS(SELECT 1 FROM(VALUES
  ('public.detector_candidate_observations'::regclass::oid),
  ('public.health_projection_work'::regclass::oid)
 ) AS target(relation_id) CROSS JOIN LATERAL(
  SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_constraint c ON c.oid=d.objid
  WHERE d.refclassid='pg_catalog.pg_class'::regclass AND d.refobjid=target.relation_id
  AND d.classid='pg_catalog.pg_constraint'::regclass AND d.deptype='n'
  AND c.contype='f' AND c.confrelid=target.relation_id LIMIT 1
 ) incoming)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN('public.detector_candidate_observations'::regclass,'public.health_projection_work'::regclass)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health projection has unsupported dependent artifacts';
 END IF;
 -- Pin each full physical source key without waiting behind a deleting producer.
 PERFORM h.id FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(
 SELECT h.id FROM public.detector_health h WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours'
 LIMIT 1 FOR KEY SHARE OF h NOWAIT) h;
 WITH source AS MATERIALIZED (
 SELECT h.payload FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT h.payload FROM public.detector_health h
 WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours' LIMIT 1) h)
 SELECT coalesce(bool_or(octet_length(payload::text)>1048576 OR jsonb_typeof(payload) IS DISTINCT FROM 'object'
 OR CASE WHEN jsonb_typeof(payload->'candidates')='array' THEN jsonb_array_length(payload->'candidates')>128
 ELSE coalesce(nullif(payload->'candidates','null'::jsonb),'[]'::jsonb)<>'[]'::jsonb END),false) INTO invalid FROM source;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health projection payload'; END IF;
 WITH source AS MATERIALIZED (
 SELECT h.payload FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT h.payload FROM public.detector_health h
 WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours' LIMIT 1) h)
 SELECT coalesce(bool_or(jsonb_typeof(c) IS DISTINCT FROM 'object'
 OR jsonb_typeof(c->'domain') IS DISTINCT FROM 'string' OR length(c->>'domain') NOT BETWEEN 1 AND 253
 OR (c->>'domain') !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
 OR CASE WHEN jsonb_typeof(c->'count')='number' THEN
 CASE WHEN (c->>'count') ~ '^[0-9]{1,7}$' THEN (c->>'count')::numeric NOT BETWEEN 1 AND 1000000 ELSE true END ELSE true END),false)
 INTO invalid FROM source CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(payload->'candidates','null'::jsonb),'[]'::jsonb)) c;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid retained health projection candidate'; END IF;
 SELECT coalesce(bool_or(n>128),false) INTO invalid FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT count(*) n FROM(SELECT 1 FROM public.detector_candidate_observations c
 WHERE c.organization_id=tenant AND c.device_id=k.device AND c.report_id=k.id AND c.received_at=k.at
 AND c.received_at>=day_start AND c.received_at<day_start+interval '24 hours' LIMIT 129) bounded) existing;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='retained health projection exceeds its report bound'; END IF;
 DELETE FROM public.detector_candidate_observations c USING jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 WHERE c.organization_id=tenant AND c.device_id=k.device AND c.report_id=k.id AND c.received_at=k.at
 AND c.received_at>=day_start AND c.received_at<day_start+interval '24 hours';
 INSERT INTO public.detector_candidate_observations(organization_id,device_id,report_id,domain,observations,window_end,received_at)
 SELECT tenant,k.device,k.id,c->>'domain',sum((c->>'count')::bigint)::bigint,h.window_end,k.at
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT h.payload,h.window_end FROM public.detector_health h
 WHERE h.organization_id=tenant AND h.device_id=k.device AND h.id=k.id AND h.received_at=k.at
 AND h.received_at>=day_start AND h.received_at<day_start+interval '24 hours' LIMIT 1) h
 CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(h.payload->'candidates','null'::jsonb),'[]'::jsonb)) c
 GROUP BY k.device,k.id,k.at,h.window_end,c->>'domain';
 GET DIAGNOSTICS candidates=ROW_COUNT;
 IF candidates>maximum*128 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health batch exceeded its candidate bound'; END IF;
 PERFORM public.replace_health_provider_observations(tenant,keys,day_start);
 DELETE FROM public.health_projection_work w USING jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 WHERE w.organization_id=tenant AND w.device_id=k.device AND w.report_id=k.id AND w.received_at=k.at;
 GET DIAGNOSTICS deleted=ROW_COUNT;
 IF deleted<>reports THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health batch lost report work'; END IF;
 -- Every exact hour was pinned before derived writes. A small key loop keeps
 -- both completion and retry plans from reopening the organization's whole queue.
 -- Both queue mutations use the complete primary key. Runtime parameter
 -- pruning keeps the hash lookup bounded without replanning every hour.
 -- The function's SET clause restores the caller's setting on return.
 PERFORM pg_catalog.set_config('plan_cache_mode','force_generic_plan',true);
 completed:=0; remaining:=0;
 FOR hour_scope IN SELECT b.device,b.at FROM unnest(devices,buckets) b(device,at) ORDER BY b.device,b.at LOOP
  DELETE FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_id=hour_scope.device
  AND w.device_scoped AND w.family='health' AND w.bucket_start=hour_scope.at
  AND NOT EXISTS(SELECT 1 FROM public.health_projection_work p WHERE p.organization_id=tenant
  AND p.device_id=hour_scope.device AND p.bucket_start=hour_scope.at);
  GET DIAGNOSTICS deleted=ROW_COUNT;
  completed:=completed+deleted;
  IF deleted=0 THEN
   UPDATE public.readmodel_work w SET available_at=clock_timestamp()+interval '100 milliseconds',attempts=0
   WHERE w.organization_id=tenant AND w.device_id=hour_scope.device
   AND w.device_scoped AND w.family='health' AND w.bucket_start=hour_scope.at;
   GET DIAGNOSTICS deleted=ROW_COUNT;
   remaining:=remaining+deleted;
  END IF;
 END LOOP;
 IF completed+remaining<>expected THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health batch lost hour markers'; END IF;
 RETURN NEXT;
END $publish$;
REVOKE ALL ON FUNCTION public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer) FROM PUBLIC;
