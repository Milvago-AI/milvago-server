CREATE OR REPLACE FUNCTION public.read_conversation_correlations(tenant uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
RETURNS TABLE(correlation_id text,conversation_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto SET jit=off SET enable_sort=off AS $read$
DECLARE from_day timestamptz; to_day timestamptz; source_day timestamptz; source_end timestamptz;
 certified boolean; outside_coverage boolean; dirty_days timestamptz[]; minima jsonb; item record;
 source_query text:=$source$
 SELECT e.correlation_id,min(e.conversation_id) FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND e.correlation_id<>'' AND e.correlation_id=ANY($6::text[]) AND e.conversation_id<>''
 GROUP BY e.correlation_id ORDER BY e.correlation_id
 $source$;
 directory_query text:=$directory$
 SELECT coalesce(jsonb_object_agg(m.correlation_id,m.conversation_id),'{}'::jsonb)
 FROM (SELECT DISTINCT unnest($6::text[]) AS correlation_id) k
 CROSS JOIN LATERAL (
  SELECT c.correlation_id,c.conversation_id FROM public.readmodel_conversation_correlations c
  WHERE c.organization_id=$1 AND c.device_id=$2 AND c.source=$3 AND c.tool=$4 AND c.provider=$5
  AND c.correlation_id=k.correlation_id AND c.bucket_start>=$7 AND c.bucket_start<$8
  AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY($9::timestamptz[]))
  ORDER BY c.conversation_id LIMIT 1
 ) m
 $directory$;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation directory organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(key_values)>256 OR octet_length(array_send(key_values))>1048576
  OR (cardinality(key_values)>0 AND (array_ndims(key_values)<>1 OR array_lower(key_values,1)<>1)) THEN
  RAISE EXCEPTION 'invalid conversation directory key batch' USING ERRCODE='22023';
 END IF;
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 IF to_regprocedure('public.read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[])') IS NOT NULL THEN
  RETURN QUERY SELECT DISTINCT key_values[k.request_index],k.conversation_id FROM public.read_conversation_global_correlations_bulk(
   tenant,array_fill(requested_device,ARRAY[cardinality(key_values)]),array_fill(requested_source,ARRAY[cardinality(key_values)]),
   array_fill(requested_tool,ARRAY[cardinality(key_values)]),array_fill(requested_provider,ARRAY[cardinality(key_values)]),key_values) k;
  RETURN;
 END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day) INTO certified;
 IF NOT certified THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values;
  RETURN;
 END IF;
 -- Older imports and unusual future records keep their original semantics.
 -- Only certified dates may use the directory; do not silently lose a key.
 EXECUTE $edge$
 SELECT EXISTS(SELECT 1 FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND e.correlation_id<>'' AND e.correlation_id=ANY($6::text[]) AND e.conversation_id<>''
 AND (e.occurred_at<$7 OR e.occurred_at>=$8))
 $edge$ INTO outside_coverage USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,from_day,to_day;
 IF outside_coverage THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values;
  RETURN;
 END IF;
 SELECT coalesce(array_agg(d.bucket_day ORDER BY d.bucket_day),ARRAY[]::timestamptz[]) INTO dirty_days FROM (
  SELECT DISTINCT date_trunc('day',w.bucket_start,'UTC') AS bucket_day FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.device_id=requested_device AND w.device_scoped AND w.family='shadow' AND (w.dirty_models&2)<>0
  AND w.bucket_start>=from_day AND w.bucket_start<to_day
  UNION SELECT from_day UNION SELECT to_day-interval '24 hours' LIMIT 33
 ) d;
 -- An initial or unusually broad rebuild retains the original bounded key
 -- lookup rather than planning one source statement per retained day.
 IF cardinality(dirty_days)>32 THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values;
  RETURN;
 END IF;
 -- As in the public correlation wrapper, discourage a sort here: absent leaf
 -- statistics can estimate one row and wrongly price a full-history sort as
 -- free. The matching ordered index stops at each requested key's minimum.
 EXECUTE directory_query INTO minima USING tenant,requested_device,requested_source,
  requested_tool,requested_provider,key_values,from_day,to_day,dirty_days;
 FOREACH source_day IN ARRAY dirty_days LOOP
  source_end:=source_day+interval '24 hours';
  FOR item IN EXECUTE $dirty$
   SELECT e.correlation_id AS key_id,min(e.conversation_id) AS minimum FROM public.conversation_eligible_metadata e
   WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
   AND e.correlation_id<>'' AND e.correlation_id=ANY($6::text[]) AND e.conversation_id<>''
   AND e.occurred_at>=$7 AND e.occurred_at<$8 GROUP BY e.correlation_id
   $dirty$ USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,source_day,source_end LOOP
   IF NOT(minima ? item.key_id) OR item.minimum<(minima->>item.key_id) THEN
    minima:=jsonb_set(minima,ARRAY[item.key_id],to_jsonb(item.minimum),true);
   END IF;
  END LOOP;
 END LOOP;
 IF pg_column_size(minima)>1048576 THEN
  RAISE EXCEPTION 'conversation directory result exceeds its bound' USING ERRCODE='54000';
 END IF;
 RETURN QUERY SELECT e.key,e.value FROM jsonb_each_text(minima) e ORDER BY e.key;
END $read$;
REVOKE ALL ON FUNCTION public.read_conversation_correlations(uuid,uuid,text,text,text,text[]) FROM PUBLIC;
