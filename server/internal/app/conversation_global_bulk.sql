-- All key sets for the same scope share one source reconstruction and epoch
-- snapshot. This private dispatcher does not authorize an API principal.
CREATE OR REPLACE FUNCTION public.conversation_global_bulk_map(tenant uuid,p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb,mode integer)
RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 4096
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $bulk_map$
DECLARE request record; scope record; requests jsonb; scope_requests jsonb; raw_frame jsonb; canonical_frame jsonb;
 forward_states jsonb; member_states jsonb; group_keys text[]; route text; item record; key_count bigint;
 emitted integer:=0; emitted_bytes bigint:=0;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation bulk scope denied';
 END IF;
 IF mode NOT IN (0,1,2) OR jsonb_typeof(p_key_sets)<>'array' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation bulk mode or keys';
 END IF;
 IF cardinality(p_devices)>256 OR cardinality(p_devices)<>cardinality(p_sources) OR cardinality(p_devices)<>cardinality(p_tools)
 OR cardinality(p_devices)<>cardinality(p_providers) OR cardinality(p_devices)<>jsonb_array_length(p_key_sets)
 OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))+octet_length(jsonb_send(p_key_sets))>1048576
 OR (cardinality(p_devices)>0 AND (array_ndims(p_devices)<>1 OR array_lower(p_devices,1)<>1
 OR array_ndims(p_sources)<>1 OR array_lower(p_sources,1)<>1 OR array_ndims(p_tools)<>1 OR array_lower(p_tools,1)<>1
 OR array_ndims(p_providers)<>1 OR array_lower(p_providers,1)<>1))
 OR EXISTS(SELECT 1 FROM unnest(p_devices,p_sources,p_tools,p_providers) r(device,source,tool,provider)
 WHERE r.device IS NULL OR r.source IS NULL OR r.tool IS NULL OR r.provider IS NULL)
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) k(value) WHERE jsonb_typeof(k.value)<>'array') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation bulk frame';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) k(value) WHERE jsonb_array_length(k.value)>256)
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_key_sets) k(value) CROSS JOIN LATERAL jsonb_array_elements(k.value) v(value) WHERE jsonb_typeof(v.value)<>'string') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation bulk key sets';
 END IF;
 SELECT coalesce(sum(jsonb_array_length(k.value)),0) INTO key_count FROM jsonb_array_elements(p_key_sets) k(value);
 IF key_count>4096 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation bulk key count exceeds its bound';
 END IF;
 -- Validate the complete request before any scope performs source IO.
 FOR request IN SELECT r.* FROM unnest(p_devices,p_sources,p_tools,p_providers) WITH ORDINALITY r(device,source,tool,provider,n) LOOP
  PERFORM public.validate_conversation_global_row_scope(tenant,request.device,request.source,request.tool,request.provider,
   ARRAY(SELECT v.value FROM jsonb_array_elements_text(p_key_sets->(request.n-1)::integer) v(value)));
 END LOOP;
 IF key_count=0 THEN RETURN; END IF;
 SELECT jsonb_agg(jsonb_build_object('request_index',r.n,'device_id',r.device,'source',r.source,'tool',r.tool,'provider',r.provider,'keys',p_key_sets->(r.n-1)::integer) ORDER BY r.n)
 INTO requests FROM unnest(p_devices,p_sources,p_tools,p_providers) WITH ORDINALITY r(device,source,tool,provider,n);
 FOR scope IN
 SELECT DISTINCT r.device_id,r.source,r.tool,r.provider FROM jsonb_to_recordset(requests) r(device_id uuid,source text,tool text,provider text,keys text[])
 WHERE cardinality(r.keys)>0 ORDER BY r.device_id,r.source,r.tool,r.provider LOOP
  SELECT jsonb_agg(to_jsonb(r) ORDER BY r.request_index) INTO scope_requests FROM jsonb_to_recordset(requests)
  r(request_index integer,device_id uuid,source text,tool text,provider text,keys text[])
  WHERE r.device_id=scope.device_id AND r.source=scope.source AND r.tool=scope.tool AND r.provider=scope.provider AND cardinality(r.keys)>0;
  SELECT f.raw_states,f.canonical_states INTO raw_frame,canonical_frame
  FROM public.conversation_global_overlay_frame(tenant,scope.device_id,scope.source,scope.tool,scope.provider) f;
  forward_states:='[]'::jsonb; member_states:='[]'::jsonb;
  IF mode IN (0,2) THEN
   WITH wanted AS MATERIALIZED (
    SELECT DISTINCT k.value AS key FROM jsonb_to_recordset(scope_requests) r(keys text[]) CROSS JOIN LATERAL unnest(r.keys) k(value)
   ), numbered AS (SELECT w.key,row_number() OVER(ORDER BY w.key) AS n FROM wanted w),
   batches AS (SELECT array_agg(n.key ORDER BY n.n) AS keys FROM numbered n GROUP BY (n.n-1)/256)
   SELECT coalesce(jsonb_agg(to_jsonb(k)),'[]'::jsonb),coalesce(array_agg(DISTINCT k.group_key),ARRAY[]::text[]) INTO forward_states,group_keys
   FROM batches b CROSS JOIN LATERAL public.conversation_global_frame_keys(tenant,scope.device_id,scope.source,scope.tool,scope.provider,b.keys,canonical_frame) k;
   IF jsonb_array_length(forward_states)>4096 OR octet_length(jsonb_send(forward_states))>8388608 THEN
    RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation bulk forward states exceed their bound';
   END IF;
  ELSE
   SELECT array_agg(DISTINCT k.value) INTO group_keys FROM jsonb_to_recordset(scope_requests) r(keys text[]) CROSS JOIN LATERAL unnest(r.keys) k(value);
  END IF;
  IF mode IN (1,2) AND cardinality(group_keys)>0 THEN
   WITH numbered AS (SELECT k.value AS key,row_number() OVER(ORDER BY k.value) AS n FROM unnest(group_keys) k(value)),
   batches AS (SELECT array_agg(n.key ORDER BY n.n) AS keys FROM numbered n GROUP BY (n.n-1)/256),
   bounded AS MATERIALIZED (
    SELECT m.* FROM batches b CROSS JOIN LATERAL public.conversation_global_frame_map(tenant,scope.device_id,scope.source,scope.tool,scope.provider,b.keys,1,raw_frame,canonical_frame) m LIMIT 4097
   ) SELECT coalesce(jsonb_agg(to_jsonb(m)),'[]'::jsonb) INTO member_states FROM bounded m;
   IF jsonb_array_length(member_states)>4096 OR octet_length(jsonb_send(member_states))>8388608 THEN
    RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation bulk members exceed their bound';
   END IF;
  END IF;
  IF mode=0 THEN
   route:='SELECT r.request_index,f.initial_key,f.group_key,NULL::text AS raw_key,f.first_at FROM requests r JOIN forward f ON f.initial_key=ANY(r.keys)';
  ELSIF mode=1 THEN
   route:='SELECT r.request_index,m.initial_key,m.group_key,m.raw_key,m.first_at FROM requests r JOIN members m ON m.group_key=ANY(r.keys)';
  ELSE
   route:='SELECT g.request_index,m.initial_key,m.group_key,m.raw_key,m.first_at FROM
    (SELECT DISTINCT r.request_index,f.group_key FROM requests r JOIN forward f ON f.initial_key=ANY(r.keys)) g JOIN members m ON m.group_key=g.group_key';
  END IF;
  FOR item IN EXECUTE 'WITH requests AS MATERIALIZED (SELECT * FROM jsonb_to_recordset($1) r(request_index integer,keys text[])),
   forward AS MATERIALIZED (SELECT * FROM jsonb_to_recordset($2) f(initial_key text,group_key text,first_at timestamptz)),
   members AS MATERIALIZED (SELECT * FROM jsonb_to_recordset($3) m(initial_key text,group_key text,raw_key text,first_at timestamptz)) '||route
  USING scope_requests,forward_states,member_states LOOP
   emitted:=emitted+1; emitted_bytes:=emitted_bytes+octet_length(jsonb_send(to_jsonb(item)));
   IF emitted>4096 OR emitted_bytes>8388608 THEN
    RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation complete bulk output exceeds its bound';
   END IF;
   request_index:=item.request_index; initial_key:=item.initial_key; group_key:=item.group_key; raw_key:=item.raw_key; first_at:=item.first_at; RETURN NEXT;
  END LOOP;
 END LOOP;
END $bulk_map$;
REVOKE ALL ON FUNCTION public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer) FROM PUBLIC;
