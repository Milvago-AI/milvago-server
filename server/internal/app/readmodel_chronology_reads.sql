-- Page callers keep the original one-pass source fallback until this scope can
-- use compact starts. Otherwise every 256-key batch would repeat a cold rebuild.
CREATE OR REPLACE FUNCTION public.conversation_chronology_ready(tenant uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $covered$
DECLARE from_day timestamptz; to_day timestamptz; certified boolean; outside_coverage boolean; dirty_count integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation chronology organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF requested_source<>'browser' OR requested_provider NOT IN ('chatgpt.com','chat.openai.com') THEN RETURN false; END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 SELECT EXISTS(SELECT 1 FROM public.readmodel_chronology_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day)
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day) INTO certified;
 IF NOT certified THEN RETURN false; END IF;
 SELECT count(*)::integer INTO dirty_count FROM (
  SELECT DISTINCT date_trunc('day',w.bucket_start,'UTC') AS bucket_day FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.device_id=requested_device AND w.device_scoped
  AND w.family='shadow' AND (w.dirty_models&2)<>0 AND w.bucket_start>=from_day AND w.bucket_start<to_day
  UNION SELECT from_day UNION SELECT to_day-interval '24 hours' LIMIT 33
 ) d;
 IF dirty_count>32 THEN RETURN false; END IF;
 EXECUTE $edge$
 SELECT EXISTS(SELECT 1 FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 AND (e.occurred_at<$6 OR e.occurred_at>=$7))
 $edge$ INTO outside_coverage USING tenant,requested_device,requested_source,requested_tool,requested_provider,from_day,to_day;
 RETURN NOT outside_coverage;
END $covered$;
REVOKE ALL ON FUNCTION public.conversation_chronology_ready(uuid,uuid,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_chronology_map(tenant uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[],inverse boolean)
RETURNS TABLE(initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $chronology$
DECLARE from_day timestamptz; to_day timestamptz; dirty_from timestamptz; dirty_to timestamptz;
 certified boolean; outside_coverage boolean; dirty_days timestamptz[]; heads_query text;
 source_query text:=$source$
 WITH conversation_events AS MATERIALIZED (
  SELECT e.id,e.occurred_at,e.kind,e.conversation_id,e.correlation_id FROM public.conversation_eligible_metadata e
  WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
  AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 ), correlation_links AS (
  SELECT e.correlation_id,min(e.conversation_id) conversation_id FROM conversation_events e
  WHERE e.conversation_id<>'' AND e.correlation_id<>'' GROUP BY e.correlation_id
 ), identified AS MATERIALIZED (
  SELECT e.occurred_at,e.kind,CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
   WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END raw_key,
   CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
   WHEN l.conversation_id IS NOT NULL THEN 'conv:'||l.conversation_id
   WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END initial_key
  FROM conversation_events e LEFT JOIN correlation_links l USING(correlation_id)
 ), threads AS (
  SELECT i.initial_key,min(i.occurred_at) started_at FROM identified i
  GROUP BY i.initial_key HAVING bool_or(i.kind IN ('prompt','response'))
 ), ordered AS (
  SELECT t.initial_key,lead(t.initial_key) OVER(ORDER BY t.started_at,t.initial_key) next_key FROM threads t
 ), mapped AS (
  SELECT i.initial_key,CASE WHEN o.initial_key NOT LIKE 'conv:%' AND o.next_key LIKE 'conv:%'
   THEN o.next_key ELSE i.initial_key END group_key,i.raw_key,i.occurred_at first_at
  FROM identified i LEFT JOIN ordered o ON o.initial_key=i.initial_key
 ) SELECT m.initial_key,m.group_key,m.raw_key,m.first_at FROM mapped m
 WHERE CASE WHEN $7::boolean THEN m.group_key ELSE m.initial_key END=ANY($6::text[])
 $source$;
 day_guard text;day_index integer;dirty_ends timestamptz[];
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation chronology organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(key_values)>256 OR octet_length(array_send(key_values))>1048576
  OR (cardinality(key_values)>0 AND (array_ndims(key_values)<>1 OR array_lower(key_values,1)<>1))
  OR EXISTS(SELECT 1 FROM unnest(key_values) k(value) WHERE k.value IS NULL) THEN
  RAISE EXCEPTION 'invalid conversation chronology key batch' USING ERRCODE='22023';
 END IF;
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 IF requested_source<>'browser' OR requested_provider NOT IN ('chatgpt.com','chat.openai.com') THEN
  RETURN QUERY SELECT DISTINCT k.value,k.value,k.value,NULL::timestamptz FROM unnest(key_values) k(value);
  RETURN;
 END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 SELECT EXISTS(SELECT 1 FROM public.readmodel_chronology_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=from_day AND c.covered_to>=to_day) INTO certified;
 IF NOT certified THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,inverse;
  RETURN;
 END IF;
 EXECUTE $edge$
 SELECT EXISTS(SELECT 1 FROM public.conversation_eligible_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 AND (e.occurred_at<$7 OR e.occurred_at>=$8))
 $edge$ INTO outside_coverage USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,from_day,to_day;
 IF outside_coverage THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,inverse;
  RETURN;
 END IF;
 SELECT coalesce(array_agg(d.bucket_day ORDER BY d.bucket_day),ARRAY[]::timestamptz[]) INTO dirty_days FROM (
  SELECT DISTINCT date_trunc('day',w.bucket_start,'UTC') AS bucket_day FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.device_id=requested_device AND w.device_scoped
  AND w.family='shadow' AND (w.dirty_models&2)<>0 AND w.bucket_start>=from_day AND w.bucket_start<to_day
  UNION SELECT from_day UNION SELECT to_day-interval '24 hours' LIMIT 33
 ) d;
 IF cardinality(dirty_days)>32 THEN
  RETURN QUERY EXECUTE source_query USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,inverse;
  RETURN;
 END IF;
 heads_query:=$clean$
 SELECT c.initial_key,c.first_at,c.has_messages FROM public.readmodel_conversation_starts c
 WHERE c.organization_id=$1 AND c.device_id=$2 AND c.source=$3 AND c.tool=$4 AND c.provider=$5
 AND c.bucket_start>=$7 AND c.bucket_start<$8
 AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY($9::timestamptz[]))
 $clean$;
 IF cardinality(dirty_days)>0 THEN
  SELECT min(d.bucket_day),max(d.bucket_day)+interval '24 hours' INTO dirty_from,dirty_to FROM unnest(dirty_days) d(bucket_day);
  SELECT array_agg(d.bucket_day+interval '24 hours' ORDER BY d.n) INTO dirty_ends FROM unnest(dirty_days) WITH ORDINALITY d(bucket_day,n);
  day_guard:='';
  IF coalesce(cardinality(dirty_days),0) NOT BETWEEN 1 AND 1096 THEN
   RAISE EXCEPTION 'conversation source day envelope exceeds its bound' USING ERRCODE='54000';
  END IF;
  FOR day_index IN 1..cardinality(dirty_days) LOOP
   IF day_index>1 THEN day_guard:=day_guard||' OR '; END IF;
   day_guard:=day_guard||format('(e.occurred_at>=($9::timestamptz[])[%s] AND e.occurred_at<($13::timestamptz[])[%s])',day_index,day_index);
  END LOOP;
  -- Literal scalar bounds prune the temporal source; the per-day lateral range
  -- replaces dirty days completely instead of adding them to stale starts.
  heads_query:=heads_query||$dirty$
  UNION ALL
  SELECT CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
   WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END initial_key,
   min(e.occurred_at) first_at,bool_or(e.kind IN ('prompt','response')) has_messages
  FROM unnest($9::timestamptz[]) d(bucket_day) CROSS JOIN LATERAL (
   SELECT e.id,e.occurred_at,e.kind,e.conversation_id,e.correlation_id FROM public.conversation_eligible_metadata e
   WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
   AND e.occurred_at>=$10 AND e.occurred_at<$11 AND e.occurred_at>=d.bucket_day AND e.occurred_at<d.bucket_day+interval '24 hours'
   AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='') AND ($dirty$||day_guard||$dirty$) OFFSET 0
  ) e GROUP BY 1
  $dirty$;
 END IF;
 RETURN QUERY EXECUTE 'WITH raw_heads AS MATERIALIZED ('||heads_query||$fold$
 ), correlation_requests AS MATERIALIZED (
  SELECT DISTINCT substring(h.initial_key FROM 6) correlation_id FROM raw_heads h WHERE h.initial_key LIKE 'corr:%'
 ), correlation_batches AS MATERIALIZED (
  SELECT array_agg(r.correlation_id ORDER BY r.correlation_id) keys FROM (
   SELECT r.correlation_id,(row_number() OVER(ORDER BY r.correlation_id)-1)/256 batch FROM correlation_requests r
  ) r GROUP BY r.batch
 ), correlation_links AS MATERIALIZED (
  SELECT k.correlation_id,k.conversation_id FROM correlation_batches b
  CROSS JOIN LATERAL public.read_conversation_correlations($1,$2,$3,$4,$5,b.keys) k
 ), identified AS MATERIALIZED (
  SELECT CASE WHEN l.conversation_id IS NOT NULL THEN 'conv:'||l.conversation_id ELSE h.initial_key END initial_key,
   h.initial_key raw_key,h.first_at,h.has_messages FROM raw_heads h LEFT JOIN correlation_links l
   ON h.initial_key='corr:'||l.correlation_id
 ), threads AS (
  SELECT i.initial_key,min(i.first_at) started_at FROM identified i GROUP BY i.initial_key HAVING bool_or(i.has_messages)
 ), ordered AS (
  SELECT t.initial_key,lead(t.initial_key) OVER(ORDER BY t.started_at,t.initial_key) next_key FROM threads t
 ), mapped AS (
  SELECT i.initial_key,CASE WHEN o.initial_key NOT LIKE 'conv:%' AND o.next_key LIKE 'conv:%'
   THEN o.next_key ELSE i.initial_key END group_key,i.raw_key,i.first_at
  FROM identified i LEFT JOIN ordered o ON o.initial_key=i.initial_key
 ) SELECT m.initial_key,m.group_key,m.raw_key,m.first_at FROM mapped m
 WHERE CASE WHEN $12::boolean THEN m.group_key ELSE m.initial_key END=ANY($6::text[])
 $fold$ USING tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,from_day,to_day,dirty_days,dirty_from,dirty_to,inverse,dirty_ends;
END $chronology$;
REVOKE ALL ON FUNCTION public.conversation_chronology_map(uuid,uuid,text,text,text,text[],boolean) FROM PUBLIC;

-- Keep raw correlation aliases inside PostgreSQL until a page needs their
-- headers. Both directions use the same chronology and statement snapshot.
CREATE OR REPLACE FUNCTION public.read_conversation_chronology(tenant uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
RETURNS TABLE(initial_key text,group_key text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $forward$
BEGIN
 IF to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL AND requested_source='browser' AND requested_provider IN ('chatgpt.com','chat.openai.com') THEN
  RETURN QUERY SELECT DISTINCT m.initial_key,m.group_key FROM public.read_conversation_global_bulk(
   tenant,ARRAY[requested_device],ARRAY[requested_source],ARRAY[requested_tool],ARRAY[requested_provider],jsonb_build_array(to_jsonb(key_values)),0) m;
  RETURN;
 END IF;
 RETURN QUERY SELECT DISTINCT m.initial_key,m.group_key FROM public.conversation_chronology_map(
  tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,false) m;
END $forward$;
REVOKE ALL ON FUNCTION public.read_conversation_chronology(uuid,uuid,text,text,text,text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_chronology_members(tenant uuid,requested_device uuid,
 requested_source text,requested_tool text,requested_provider text,key_values text[])
RETURNS TABLE(initial_key text,group_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $inverse$
BEGIN
 IF to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL AND requested_source='browser' AND requested_provider IN ('chatgpt.com','chat.openai.com') THEN
  RETURN QUERY SELECT m.raw_key,m.group_key,min(m.first_at) FROM public.read_conversation_global_bulk(
   tenant,ARRAY[requested_device],ARRAY[requested_source],ARRAY[requested_tool],ARRAY[requested_provider],jsonb_build_array(to_jsonb(key_values)),1) m
  GROUP BY m.raw_key,m.group_key;
  RETURN;
 END IF;
 RETURN QUERY SELECT m.raw_key,m.group_key,min(m.first_at) FROM public.conversation_chronology_map(
  tenant,requested_device,requested_source,requested_tool,requested_provider,key_values,true) m
 GROUP BY m.raw_key,m.group_key;
END $inverse$;
REVOKE ALL ON FUNCTION public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[]) FROM PUBLIC;
