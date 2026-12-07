-- Shared status is owner-only. A bounded batch plans temporal source edges once,
-- without letting an API caller assert that its coverage or dirty days are clean.
CREATE OR REPLACE FUNCTION public.conversation_projection_scopes(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[])
RETURNS TABLE(request_index integer,device_id uuid,source text,tool text,provider text,dirty_days timestamptz[],correlation_ready boolean,chronology_ready boolean)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $scopes$
DECLARE from_day timestamptz;to_day timestamptz;correlations boolean;chronology boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(p_devices)>256
  OR cardinality(p_devices)<>cardinality(p_sources) OR cardinality(p_devices)<>cardinality(p_tools) OR cardinality(p_devices)<>cardinality(p_providers)
  OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))>1048576
  OR (cardinality(p_devices)>0 AND (array_ndims(p_devices)<>1 OR array_lower(p_devices,1)<>1
   OR array_ndims(p_sources)<>1 OR array_lower(p_sources,1)<>1 OR array_ndims(p_tools)<>1 OR array_lower(p_tools,1)<>1
   OR array_ndims(p_providers)<>1 OR array_lower(p_providers,1)<>1))
  OR EXISTS(SELECT 1 FROM unnest(p_devices,p_sources,p_tools,p_providers) r(device,source,tool,provider)
   WHERE r.device IS NULL OR r.source IS NULL OR r.tool IS NULL OR r.provider IS NULL) THEN
  RAISE EXCEPTION 'invalid conversation projection scope batch' USING ERRCODE='22023';
 END IF;
 IF cardinality(p_devices)=0 THEN RETURN; END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day),
 EXISTS(SELECT 1 FROM public.readmodel_chronology_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day) INTO correlations,chronology;
 IF NOT correlations THEN
  RETURN QUERY SELECT r.n::integer,r.device,r.source,r.tool,r.provider,ARRAY[]::timestamptz[],false,false
  FROM unnest(p_devices,p_sources,p_tools,p_providers) WITH ORDINALITY r(device,source,tool,provider,n);
  RETURN;
 END IF;
 RETURN QUERY EXECUTE $status$
 WITH requests AS MATERIALIZED (
  SELECT r.n::integer AS request_index,r.device,r.source,r.tool,r.provider
  FROM unnest($2::uuid[],$3::text[],$4::text[],$5::text[]) WITH ORDINALITY r(device,source,tool,provider,n)
 ), devices AS MATERIALIZED (SELECT DISTINCT r.device FROM requests r),
 dirty AS MATERIALIZED (
  SELECT d.device,coalesce(array_agg(w.bucket_day) FILTER(WHERE w.bucket_day IS NOT NULL),ARRAY[]::timestamptz[]) AS days
  FROM devices d LEFT JOIN LATERAL (
   SELECT DISTINCT date_trunc('day',w.bucket_start,'UTC') AS bucket_day FROM public.readmodel_work w
   WHERE w.organization_id=$1 AND w.device_id=d.device AND w.device_scoped AND w.family='shadow'
   AND (w.dirty_models&2)<>0 AND w.bucket_start>=$6 AND w.bucket_start<$7
   UNION SELECT $6::timestamptz UNION SELECT $7::timestamptz-interval '24 hours' LIMIT 33
  ) w ON true GROUP BY d.device
 ), edges AS MATERIALIZED (
  SELECT r.request_index,bool_or(e.correlation_id<>'' AND e.conversation_id<>'') AS correlation_edge,
   bool_or(e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
    AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')) AS chronology_edge
  FROM public.conversation_eligible_metadata e JOIN requests r
  ON r.device=e.device_id AND r.source=e.source AND r.tool=e.tool AND r.provider=e.provider
  WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[])
  AND ((e.correlation_id<>'' AND e.conversation_id<>'') OR (e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
   AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')))
  AND (e.occurred_at<$6 OR e.occurred_at>=$7) GROUP BY r.request_index
 ) SELECT r.request_index,r.device,r.source,r.tool,r.provider,d.days,
  cardinality(d.days)<=32 AND NOT coalesce(e.correlation_edge,false),
  $8::boolean AND r.source='browser' AND r.provider IN ('chatgpt.com','chat.openai.com')
   AND cardinality(d.days)<=32 AND NOT coalesce(e.chronology_edge,false)
 FROM requests r JOIN dirty d USING(device) LEFT JOIN edges e USING(request_index)
 $status$ USING tenant,p_devices,p_sources,p_tools,p_providers,from_day,to_day,chronology;
END $scopes$;
REVOKE ALL ON FUNCTION public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_correlation_bulk(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_keys text[])
RETURNS TABLE(request_index integer,conversation_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $bulk$
DECLARE statuses jsonb;has_fallback boolean;has_dirty boolean;from_day timestamptz;to_day timestamptz;
 dirty_from timestamptz;dirty_to timestamptz;values_query text;
 requests_query text:=$requests$
 WITH requests AS MATERIALIZED (
  SELECT s.*,k.correlation_id FROM jsonb_to_recordset($7::jsonb)
   s(request_index integer,device_id uuid,source text,tool text,provider text,dirty_days timestamptz[],correlation_ready boolean)
  JOIN unnest($6::text[]) WITH ORDINALITY k(correlation_id,n) ON k.n=s.request_index
 ), values_found AS (
 $requests$;
 day_guard text;day_index integer;dirty_starts timestamptz[];dirty_ends timestamptz[];
BEGIN
 IF to_regprocedure('public.read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[])') IS NOT NULL THEN
  RETURN QUERY SELECT * FROM public.read_conversation_global_correlations_bulk(tenant,p_devices,p_sources,p_tools,p_providers,p_keys);
  RETURN;
 END IF;
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(p_keys)<>cardinality(p_devices) OR cardinality(p_keys)>256
  OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))+octet_length(array_send(p_keys))>1048576
  OR (cardinality(p_keys)>0 AND (array_ndims(p_keys)<>1 OR array_lower(p_keys,1)<>1))
  OR EXISTS(SELECT 1 FROM unnest(p_keys) k(value) WHERE k.value IS NULL) THEN
  RAISE EXCEPTION 'invalid conversation correlation scope batch' USING ERRCODE='22023';
 END IF;
 SELECT jsonb_agg(to_jsonb(s)),coalesce(bool_or(NOT s.correlation_ready),false),
  coalesce(bool_or(s.correlation_ready AND cardinality(s.dirty_days)>0),false)
 INTO statuses,has_fallback,has_dirty FROM public.conversation_projection_scopes(tenant,p_devices,p_sources,p_tools,p_providers) s;
 IF cardinality(p_keys)=0 THEN RETURN; END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 values_query:=$clean$
 SELECT r.request_index,c.conversation_id FROM requests r JOIN public.readmodel_conversation_correlations c
 ON c.organization_id=$1 AND c.device_id=r.device_id AND c.source=r.source AND c.tool=r.tool AND c.provider=r.provider
 AND c.correlation_id=r.correlation_id
 WHERE r.correlation_ready AND r.correlation_id<>'' AND c.bucket_start>=$8 AND c.bucket_start<$9
 AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY(r.dirty_days))
 $clean$;
 IF has_dirty THEN
  SELECT min(d.bucket_day),max(d.bucket_day)+interval '24 hours',
   array_agg(d.bucket_day ORDER BY d.bucket_day),array_agg(d.bucket_day+interval '24 hours' ORDER BY d.bucket_day)
  INTO dirty_from,dirty_to,dirty_starts,dirty_ends FROM (
   SELECT DISTINCT d.bucket_day FROM jsonb_to_recordset(statuses) s(dirty_days timestamptz[],correlation_ready boolean)
   CROSS JOIN LATERAL unnest(s.dirty_days) d(bucket_day) WHERE s.correlation_ready) d;
  day_guard:='';
  IF coalesce(cardinality(dirty_starts),0) NOT BETWEEN 1 AND 1096 THEN
   RAISE EXCEPTION 'conversation source day envelope exceeds its bound' USING ERRCODE='54000';
  END IF;
  FOR day_index IN 1..cardinality(dirty_starts) LOOP
   IF day_index>1 THEN day_guard:=day_guard||' OR '; END IF;
   day_guard:=day_guard||format('(e.occurred_at>=($12::timestamptz[])[%s] AND e.occurred_at<($13::timestamptz[])[%s])',day_index,day_index);
  END LOOP;
  values_query:=values_query||$dirty$
  UNION ALL
  SELECT r.request_index,e.conversation_id FROM public.conversation_eligible_metadata e JOIN requests r
  ON r.device_id=e.device_id AND r.source=e.source AND r.tool=e.tool AND r.provider=e.provider AND r.correlation_id=e.correlation_id
  WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[]) AND r.correlation_ready
  AND e.correlation_id<>'' AND e.conversation_id<>'' AND e.occurred_at>=$10 AND e.occurred_at<$11
  AND date_trunc('day',e.occurred_at,'UTC')=ANY(r.dirty_days)
  AND ($dirty$||day_guard||$dirty$)
  $dirty$;
 END IF;
 IF has_fallback THEN
  values_query:=values_query||$fallback$
  UNION ALL
  SELECT r.request_index,e.conversation_id FROM public.conversation_eligible_metadata e JOIN requests r
  ON r.device_id=e.device_id AND r.source=e.source AND r.tool=e.tool AND r.provider=e.provider AND r.correlation_id=e.correlation_id
  WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[]) AND NOT r.correlation_ready
  AND e.correlation_id<>'' AND e.conversation_id<>''
  $fallback$;
 END IF;
 RETURN QUERY EXECUTE requests_query||values_query||') SELECT v.request_index,min(v.conversation_id) FROM values_found v GROUP BY v.request_index'
 USING tenant,p_devices,p_sources,p_tools,p_providers,p_keys,statuses,from_day,to_day,dirty_from,dirty_to,dirty_starts,dirty_ends;
END $bulk$;
REVOKE ALL ON FUNCTION public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[]) FROM PUBLIC;
