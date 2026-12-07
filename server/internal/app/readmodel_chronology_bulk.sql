-- Keep the ordered chronology and its mapping single-pass. A low estimate for
-- opaque scope results must not sort the same threads for every retained head.
CREATE OR REPLACE FUNCTION public.conversation_chronology_bulk_map_mode(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb,mode integer)
RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $map$
DECLARE statuses jsonb;has_fallback boolean;has_dirty boolean;from_day timestamptz;to_day timestamptz;
 dirty_from timestamptz;dirty_to timestamptz;headers_query text;heads_query text;links_query text;query text;
 day_guard text;day_index integer;dirty_starts timestamptz[];dirty_ends timestamptz[];
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF mode NOT IN (0,1,2) THEN
  RAISE EXCEPTION 'invalid conversation chronology projection mode' USING ERRCODE='22023';
 END IF;
 IF jsonb_typeof(p_key_sets)<>'array' THEN
  RAISE EXCEPTION 'invalid conversation chronology bulk keys' USING ERRCODE='22023';
 END IF;
 IF jsonb_array_length(p_key_sets)<>cardinality(p_devices)
  OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))+octet_length(jsonb_send(p_key_sets))>1048576
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) s(value) WHERE jsonb_typeof(s.value)<>'array') THEN
  RAISE EXCEPTION 'invalid conversation chronology bulk keys' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) s(value) WHERE jsonb_array_length(s.value)>256)
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) s(value) CROSS JOIN LATERAL jsonb_array_elements(s.value) k(value)
   WHERE jsonb_typeof(k.value)<>'string') THEN
  RAISE EXCEPTION 'invalid conversation chronology bulk keys' USING ERRCODE='22023';
 END IF;
 SELECT jsonb_agg(to_jsonb(s)||jsonb_build_object('keys',p_key_sets->(s.request_index-1))),
  coalesce(bool_or(NOT s.chronology_ready AND s.source='browser' AND s.provider IN ('chatgpt.com','chat.openai.com')),false),
  coalesce(bool_or(s.chronology_ready AND cardinality(s.dirty_days)>0),false)
 INTO statuses,has_fallback,has_dirty FROM public.conversation_projection_scopes(tenant,p_devices,p_sources,p_tools,p_providers) s;
 IF cardinality(p_devices)=0 OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) k(value) WHERE jsonb_array_length(k.value)>0) THEN RETURN; END IF;
 SELECT b.from_day,b.to_day INTO from_day,to_day FROM public.conversation_read_bounds(tenant) b;
 query:=$requests$
 WITH raw_requests AS MATERIALIZED (
  SELECT * FROM jsonb_to_recordset($7::jsonb)
   r(request_index integer,device_id uuid,source text,tool text,provider text,dirty_days timestamptz[],chronology_ready boolean,keys text[])
 ), scope_values AS MATERIALIZED (
  SELECT DISTINCT device_id,source,tool,provider,dirty_days,chronology_ready FROM raw_requests
 ), scopes AS MATERIALIZED (
  SELECT row_number() OVER(ORDER BY device_id,source,tool,provider) AS scope_id,s.* FROM scope_values s
 ), requests AS MATERIALIZED (
  SELECT r.request_index,r.keys,r.source,r.provider,s.scope_id FROM raw_requests r JOIN scopes s
  ON s.device_id=r.device_id AND s.source=r.source AND s.tool=r.tool AND s.provider=r.provider
 )
 $requests$;
 headers_query:='';
 IF has_dirty THEN
  SELECT min(d.bucket_day),max(d.bucket_day)+interval '24 hours',
   array_agg(d.bucket_day ORDER BY d.bucket_day),array_agg(d.bucket_day+interval '24 hours' ORDER BY d.bucket_day)
  INTO dirty_from,dirty_to,dirty_starts,dirty_ends FROM (
   SELECT DISTINCT d.bucket_day FROM jsonb_to_recordset(statuses) s(dirty_days timestamptz[],chronology_ready boolean)
   CROSS JOIN LATERAL unnest(s.dirty_days) d(bucket_day) WHERE s.chronology_ready) d;
  day_guard:='';
  IF coalesce(cardinality(dirty_starts),0) NOT BETWEEN 1 AND 1096 THEN
   RAISE EXCEPTION 'conversation source day envelope exceeds its bound' USING ERRCODE='54000';
  END IF;
  FOR day_index IN 1..cardinality(dirty_starts) LOOP
   IF day_index>1 THEN day_guard:=day_guard||' OR '; END IF;
   day_guard:=day_guard||format('(e.occurred_at>=($13::timestamptz[])[%s] AND e.occurred_at<($14::timestamptz[])[%s])',day_index,day_index);
  END LOOP;
  headers_query:=$dirty$
  SELECT s.scope_id,e.id,e.occurred_at,e.kind,e.conversation_id,e.correlation_id FROM public.conversation_eligible_metadata e JOIN scopes s
  ON s.device_id=e.device_id AND s.source=e.source AND s.tool=e.tool AND s.provider=e.provider
  WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[]) AND s.chronology_ready
  AND e.occurred_at>=$10 AND e.occurred_at<$11 AND date_trunc('day',e.occurred_at,'UTC')=ANY(s.dirty_days)
  AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
  AND ($dirty$||day_guard||$dirty$)
  $dirty$;
 END IF;
 IF has_fallback THEN
  IF headers_query<>'' THEN headers_query:=headers_query||' UNION ALL '; END IF;
  headers_query:=headers_query||$fallback$
  SELECT s.scope_id,e.id,e.occurred_at,e.kind,e.conversation_id,e.correlation_id FROM public.conversation_eligible_metadata e JOIN scopes s
  ON s.device_id=e.device_id AND s.source=e.source AND s.tool=e.tool AND s.provider=e.provider
  WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[]) AND NOT s.chronology_ready
  AND s.source='browser' AND s.provider IN ('chatgpt.com','chat.openai.com')
  AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
  $fallback$;
 END IF;
 heads_query:=$clean$
 SELECT s.scope_id,c.initial_key AS raw_key,c.first_at,c.has_messages FROM public.readmodel_conversation_starts c JOIN scopes s
 ON s.device_id=c.device_id AND s.source=c.source AND s.tool=c.tool AND s.provider=c.provider
 WHERE c.organization_id=$1 AND c.device_id=ANY($2::uuid[]) AND s.chronology_ready AND c.bucket_start>=$8 AND c.bucket_start<$9
 AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY(s.dirty_days))
 $clean$;
 IF headers_query<>'' THEN
  query:=query||', source_headers AS MATERIALIZED ('||headers_query||')';
  heads_query:=heads_query||$source_heads$
  UNION ALL SELECT e.scope_id,CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
   WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END,
  min(e.occurred_at),bool_or(e.kind IN ('prompt','response')) FROM source_headers e GROUP BY 1,2
  $source_heads$;
 END IF;
 query:=query||', raw_heads AS MATERIALIZED ('||heads_query||$correlations$
 ), correlation_requests AS MATERIALIZED (
  SELECT DISTINCT h.scope_id,substring(h.raw_key FROM 6) AS correlation_id FROM raw_heads h WHERE h.raw_key LIKE 'corr:%'
 )
 $correlations$;
 links_query:=$clean_links$
 SELECT r.scope_id,r.correlation_id,c.conversation_id FROM correlation_requests r JOIN scopes s USING(scope_id)
 JOIN public.readmodel_conversation_correlations c ON c.organization_id=$1 AND c.device_id=s.device_id
 AND c.source=s.source AND c.tool=s.tool AND c.provider=s.provider AND c.correlation_id=r.correlation_id
 WHERE s.chronology_ready AND c.bucket_start>=$8 AND c.bucket_start<$9 AND NOT(date_trunc('day',c.bucket_start,'UTC')=ANY(s.dirty_days))
 $clean_links$;
 IF headers_query<>'' THEN
  links_query:=links_query||$source_links$
  UNION ALL SELECT e.scope_id,e.correlation_id,e.conversation_id FROM source_headers e
  JOIN correlation_requests r USING(scope_id,correlation_id) WHERE e.correlation_id<>'' AND e.conversation_id<>''
  $source_links$;
 END IF;
 query:=query||', link_values AS ('||links_query||$fold$
 ), links AS MATERIALIZED (SELECT v.scope_id,v.correlation_id,min(v.conversation_id) AS conversation_id FROM link_values v GROUP BY 1,2),
 identified AS MATERIALIZED (
  SELECT h.scope_id,CASE WHEN l.conversation_id IS NOT NULL THEN 'conv:'||l.conversation_id ELSE h.raw_key END AS initial_key,
   h.raw_key,h.first_at,h.has_messages FROM raw_heads h FULL JOIN links l ON l.scope_id=h.scope_id AND h.raw_key='corr:'||l.correlation_id
   WHERE CASE WHEN h.scope_id IS NULL THEN false ELSE true END
 ), threads AS (
  SELECT i.scope_id,i.initial_key,min(i.first_at) AS started_at FROM identified i GROUP BY 1,2 HAVING bool_or(i.has_messages)
 ), ordered AS MATERIALIZED (
  SELECT t.scope_id,t.initial_key,lead(t.initial_key) OVER(PARTITION BY t.scope_id ORDER BY t.started_at,t.initial_key) AS next_key FROM threads t
 ), mapped AS MATERIALIZED (
  SELECT i.scope_id,i.initial_key,CASE WHEN o.initial_key NOT LIKE 'conv:%' AND o.next_key LIKE 'conv:%' THEN o.next_key ELSE i.initial_key END AS group_key,
   i.raw_key,i.first_at FROM identified i FULL JOIN ordered o USING(scope_id,initial_key)
   WHERE CASE WHEN i.scope_id IS NULL THEN false ELSE true END
 )
 $fold$;
 IF mode=2 THEN
  query:=query||$selected$
 , requested_groups AS MATERIALIZED (
  SELECT DISTINCT r.request_index,m.group_key FROM requests r FULL JOIN mapped m USING(scope_id)
  WHERE CASE WHEN r.request_index IS NULL THEN false WHEN m.scope_id IS NULL THEN false ELSE m.initial_key=ANY(r.keys) END
 ) SELECT r.request_index,m.initial_key,m.group_key,m.raw_key,m.first_at
 FROM requests r FULL JOIN mapped m USING(scope_id)
 FULL JOIN requested_groups g ON g.request_index=r.request_index AND g.group_key=m.group_key
 WHERE CASE WHEN r.request_index IS NULL THEN false WHEN m.scope_id IS NULL THEN false WHEN g.request_index IS NULL THEN false ELSE true END
 $selected$;
 ELSE
  query:=query||$lookup$
 SELECT r.request_index,m.initial_key,m.group_key,m.raw_key,m.first_at FROM requests r FULL JOIN mapped m USING(scope_id)
 WHERE CASE WHEN r.request_index IS NULL THEN false WHEN m.scope_id IS NULL THEN false
  ELSE (CASE WHEN $12::integer=1 THEN m.group_key ELSE m.initial_key END)=ANY(r.keys) END
 $lookup$;
 END IF;
 query:=query||$echo$
 UNION ALL SELECT r.request_index,k.value,k.value,k.value,NULL::timestamptz FROM requests r CROSS JOIN LATERAL unnest(r.keys) k(value)
 WHERE r.source<>'browser' OR r.provider NOT IN ('chatgpt.com','chat.openai.com')
 $echo$;
 RETURN QUERY EXECUTE query USING tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,statuses,from_day,to_day,dirty_from,dirty_to,mode,dirty_starts,dirty_ends;
END $map$;
REVOKE ALL ON FUNCTION public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_chronology_bulk_map(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb,inverse boolean)
RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $compatibility$
BEGIN
 RETURN QUERY SELECT * FROM public.conversation_chronology_bulk_map_mode(
 tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,CASE WHEN inverse THEN 1 ELSE 0 END);
END $compatibility$;
REVOKE ALL ON FUNCTION public.conversation_chronology_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_chronology_bulk(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
RETURNS TABLE(request_index integer,initial_key text,group_key text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $forward$
BEGIN
 IF to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL AND NOT EXISTS(SELECT 1 FROM unnest(p_sources,p_providers) s(source,provider) WHERE s.source IS NULL OR s.provider IS NULL OR s.source<>'browser' OR s.provider NOT IN ('chatgpt.com','chat.openai.com')) THEN
  RETURN QUERY SELECT DISTINCT m.request_index,m.initial_key,m.group_key FROM public.read_conversation_global_bulk(
   tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,0) m;
  RETURN;
 END IF;
 RETURN QUERY SELECT DISTINCT m.request_index,m.initial_key,m.group_key FROM public.conversation_chronology_bulk_map(
 tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,false) m;
END $forward$;
REVOKE ALL ON FUNCTION public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_chronology_bulk_members(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
RETURNS TABLE(request_index integer,initial_key text,group_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $inverse$
BEGIN
 IF to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL AND NOT EXISTS(SELECT 1 FROM unnest(p_sources,p_providers) s(source,provider) WHERE s.source IS NULL OR s.provider IS NULL OR s.source<>'browser' OR s.provider NOT IN ('chatgpt.com','chat.openai.com')) THEN
  RETURN QUERY SELECT m.request_index,m.raw_key,m.group_key,min(m.first_at) FROM public.read_conversation_global_bulk(
   tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,1) m GROUP BY 1,2,3;
  RETURN;
 END IF;
 RETURN QUERY SELECT m.request_index,m.raw_key,m.group_key,min(m.first_at) FROM public.conversation_chronology_bulk_map(
 tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,true) m GROUP BY 1,2,3;
END $inverse$;
REVOKE ALL ON FUNCTION public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_chronology_bulk_projection(tenant uuid,
 p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb)
RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=force_custom_plan SET jit=off AS $projection$
BEGIN
 IF to_regprocedure('public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer)') IS NOT NULL AND NOT EXISTS(SELECT 1 FROM unnest(p_sources,p_providers) s(source,provider) WHERE s.source IS NULL OR s.provider IS NULL OR s.source<>'browser' OR s.provider NOT IN ('chatgpt.com','chat.openai.com')) THEN
  RETURN QUERY SELECT m.request_index,m.initial_key,m.group_key,m.raw_key,min(m.first_at) FROM public.read_conversation_global_bulk(
   tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,2) m GROUP BY 1,2,3,4;
  RETURN;
 END IF;
 RETURN QUERY SELECT m.request_index,m.initial_key,m.group_key,m.raw_key,min(m.first_at)
 FROM public.conversation_chronology_bulk_map_mode(tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,2) m
 GROUP BY 1,2,3,4;
END $projection$;
REVOKE ALL ON FUNCTION public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb) FROM PUBLIC;
