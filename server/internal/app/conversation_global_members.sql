-- Frames are constructed by an owner-only caller in this same SQL statement.
-- Enumerate bounded membership streams, never the scope's retained history.
CREATE OR REPLACE FUNCTION public.conversation_global_frame_raw_members(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,canonical_keys text[],raw_frame jsonb)
RETURNS TABLE(initial_key text,normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 4096
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $raw_members$
DECLARE active_generation bigint; active_phase text; chosen_side smallint; item record; emitted integer:=0; emitted_bytes bigint:=0;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,canonical_keys);
 IF jsonb_typeof(raw_frame)<>'array' OR octet_length(jsonb_send(raw_frame))>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation raw frame';
 END IF;
 IF jsonb_array_length(raw_frame)>4096 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation raw frame count'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation' AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='private global conversation raw frame requires its statement pin';
 END IF;
 SELECT e.generation,e.phase INTO active_generation,active_phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle'); chosen_side:=CASE WHEN active_phase='committed' THEN 1 ELSE 0 END;
 FOR item IN EXECUTE $membership$
 WITH changed AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($7::jsonb) r(initial_key text,normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
 ), requested AS MATERIALIZED (SELECT DISTINCT k.value AS key FROM unnest($6::text[]) k(value)),
 ordinary AS MATERIALIZED (
 SELECT b.* FROM requested k CROSS JOIN LATERAL (
 SELECT b.initial_key,b.normalized_key,b.first_at,b.head_count,b.message_head_count,NULL::bigint AS generation
 FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5
 AND b.staged_generation IS NULL AND b.head_count>0 AND b.normalized_key=k.key
 AND b.initial_key NOT IN (SELECT c.initial_key FROM changed c)
 ORDER BY b.first_at,b.initial_key LIMIT 4097) b LIMIT 4097
 ), staged AS MATERIALIZED (
 SELECT s.* FROM requested k CROSS JOIN LATERAL (
 SELECT s.initial_key,s.normalized_key,s.first_at,s.head_count,s.message_head_count,s.generation
 FROM public.readmodel_conversation_raw_stage s
 WHERE $9::text IN ('preparing','committed') AND s.organization_id=$1 AND s.device_id=$2 AND s.source=$3 AND s.tool=$4 AND s.provider=$5
 AND s.generation=$8 AND s.side=$10 AND s.head_count>0 AND s.normalized_key=k.key
 AND s.initial_key NOT IN (SELECT c.initial_key FROM changed c)
 ORDER BY s.first_at,s.initial_key LIMIT 4097) s LIMIT 4097
 ), candidates AS MATERIALIZED (
 SELECT b.* FROM ordinary b UNION ALL SELECT s.* FROM staged s
 UNION ALL SELECT c.*,NULL::bigint FROM changed c WHERE c.head_count>0 AND c.normalized_key=ANY($6::text[])
 ) SELECT c.initial_key,c.normalized_key,c.first_at,c.head_count,c.message_head_count,
 c.generation IS NOT NULL AND (b.staged_generation IS DISTINCT FROM c.generation OR o.initial_key IS NULL OR n.initial_key IS NULL) AS invalid_stage
 FROM candidates c
 LEFT JOIN LATERAL (SELECT b.staged_generation FROM public.readmodel_conversation_raw b
 WHERE c.generation IS NOT NULL AND b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5 AND b.initial_key=c.initial_key LIMIT 1) b ON true
 LEFT JOIN LATERAL (SELECT o.initial_key FROM public.readmodel_conversation_raw_stage o
 WHERE o.organization_id=$1 AND o.device_id=$2 AND o.source=$3 AND o.tool=$4 AND o.provider=$5 AND o.initial_key=c.initial_key AND o.generation=c.generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.initial_key FROM public.readmodel_conversation_raw_stage n
 WHERE n.organization_id=$1 AND n.device_id=$2 AND n.source=$3 AND n.tool=$4 AND n.provider=$5 AND n.initial_key=c.initial_key AND n.generation=c.generation AND n.side=1 LIMIT 1) n ON true
 ORDER BY c.normalized_key,c.first_at,c.initial_key LIMIT 4097
 $membership$ USING tenant,device_key,source_name,tool_name,provider_name,canonical_keys,raw_frame,active_generation,active_phase,chosen_side LOOP
  IF item.invalid_stage THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation raw membership stage is incomplete'; END IF;
  emitted:=emitted+1; emitted_bytes:=emitted_bytes+octet_length(jsonb_send(to_jsonb(item)));
  IF emitted>4096 OR emitted_bytes>8388608 THEN
   RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation membership exceeds its bound';
  END IF;
  initial_key:=item.initial_key; normalized_key:=item.normalized_key; first_at:=item.first_at;
  head_count:=item.head_count; message_head_count:=item.message_head_count; RETURN NEXT;
 END LOOP;
END $raw_members$;
REVOKE ALL ON FUNCTION public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb) FROM PUBLIC;

-- A named message-bearing group can absorb only its immediate orphan
-- predecessor. Navigation-only points and nontransitive orphan chains retain
-- the same grouping as the independent retained-source chronology.
CREATE OR REPLACE FUNCTION public.conversation_global_frame_map(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,key_values text[],mode integer,raw_frame jsonb,canonical_frame jsonb)
RETURNS TABLE(initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 4096
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $frame_map$
DECLARE group_keys text[]; points jsonb; members jsonb:='[]'::jsonb; batch record; addition jsonb; invalid boolean;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,key_values);
 IF mode NOT IN (1,2) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation membership mode'; END IF;
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 IF mode=2 THEN
  SELECT coalesce(array_agg(DISTINCT g.group_key),ARRAY[]::text[]) INTO group_keys
  FROM public.conversation_global_frame_keys(tenant,device_key,source_name,tool_name,provider_name,key_values,canonical_frame) g;
 ELSE SELECT array_agg(DISTINCT k.value) INTO group_keys FROM unnest(key_values) k(value);
 END IF;
 IF cardinality(group_keys)=0 THEN RETURN; END IF;
 WITH replacement AS MATERIALIZED (
 SELECT r.* FROM jsonb_to_recordset(canonical_frame) r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 ), eligible AS MATERIALIZED (
 SELECT * FROM public.conversation_global_frame_keys(tenant,device_key,source_name,tool_name,provider_name,group_keys,canonical_frame)
 ), current AS (
 SELECT b.* FROM public.conversation_global_canonical_rows(tenant,device_key,source_name,tool_name,provider_name,group_keys) b
 WHERE b.raw_count>0 AND NOT EXISTS(SELECT 1 FROM replacement r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT r.* FROM replacement r WHERE r.raw_count>0 AND r.initial_key=ANY(group_keys)
 ) SELECT coalesce(jsonb_agg(to_jsonb(c)||jsonb_build_object('group_key',c.initial_key) ORDER BY c.initial_key),'[]'::jsonb) INTO points
 FROM current c JOIN eligible e ON e.initial_key=c.initial_key AND e.group_key=e.initial_key;
 FOR batch IN
 SELECT jsonb_agg(jsonb_build_object('at',p.first_at,'key',p.initial_key,'direction',-1) ORDER BY p.n) AS requests
 FROM (SELECT r.*,row_number() OVER(ORDER BY r.initial_key) AS n
 FROM jsonb_to_recordset(points) r(initial_key text,first_at timestamptz,message_raw_count bigint)
 WHERE r.initial_key LIKE 'conv:%' AND r.message_raw_count>0) p GROUP BY (p.n-1)/128 LOOP
  SELECT coalesce(jsonb_agg(jsonb_build_object('initial_key',n.initial_key,'group_key',batch.requests->(n.request_index-1)->>'key',
   'first_at',n.first_at,'raw_count',n.raw_count,'message_raw_count',n.message_raw_count)),'[]'::jsonb) INTO addition
  FROM public.conversation_global_frame_neighbors(tenant,device_key,source_name,tool_name,provider_name,batch.requests,canonical_frame) n
  WHERE n.initial_key NOT LIKE 'conv:%';
  points:=points||addition;
 END LOOP;
 IF jsonb_array_length(points)>512 OR octet_length(jsonb_send(points))>4194304 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation group frame exceeds its bound';
 END IF;
 IF (SELECT count(DISTINCT r.value->>'initial_key') FROM jsonb_array_elements(points) r(value))<>jsonb_array_length(points) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation groups have overlapping canonical members';
 END IF;
 -- A request has at most 256 groups and 256 absorbed predecessors. Keep both
 -- member-key batches within the row-scope contract and enforce one total cap.
 FOR batch IN
 SELECT array_agg(p.initial_key ORDER BY p.n) AS keys FROM (
 SELECT r.initial_key,row_number() OVER(ORDER BY r.initial_key) AS n FROM jsonb_to_recordset(points) r(initial_key text)
 ) p GROUP BY (p.n-1)/256 LOOP
  SELECT coalesce(jsonb_agg(to_jsonb(m)),'[]'::jsonb) INTO addition
  FROM public.conversation_global_frame_raw_members(tenant,device_key,source_name,tool_name,provider_name,batch.keys,raw_frame) m;
  members:=members||addition;
  IF jsonb_array_length(members)>4096 OR octet_length(jsonb_send(members))>8388608 THEN
   RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation complete membership exceeds its bound';
  END IF;
 END LOOP;
 WITH expected AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset(points) p(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 ), actual AS (
 SELECT m.normalized_key AS initial_key,min(m.first_at) AS first_at,count(*)::bigint AS raw_count,
 count(*) FILTER(WHERE m.message_head_count>0)::bigint AS message_raw_count
 FROM jsonb_to_recordset(members) m(initial_key text,normalized_key text,first_at timestamptz,message_head_count bigint) GROUP BY m.normalized_key
 ) SELECT EXISTS(SELECT 1 FROM expected e FULL JOIN actual a USING(initial_key)
 WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.first_at,e.raw_count,e.message_raw_count) IS DISTINCT FROM (a.first_at,a.raw_count,a.message_raw_count))
 OR (SELECT count(DISTINCT m.value->>'initial_key') FROM jsonb_array_elements(members) m(value))<>jsonb_array_length(members) INTO invalid;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation membership differs from its canonical state'; END IF;
 RETURN QUERY SELECT p.initial_key,p.group_key,m.initial_key,m.first_at
 FROM jsonb_to_recordset(members) m(initial_key text,normalized_key text,first_at timestamptz)
 JOIN jsonb_to_recordset(points) p(initial_key text,group_key text) ON p.initial_key=m.normalized_key;
END $frame_map$;
REVOKE ALL ON FUNCTION public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_overlay_map(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,key_values text[],mode integer)
RETURNS TABLE(initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 4096
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $membership_frame$
DECLARE raw_frame jsonb; canonical_frame jsonb;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,key_values);
 IF mode NOT IN (1,2) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation membership mode'; END IF;
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 SELECT f.raw_states,f.canonical_states INTO raw_frame,canonical_frame FROM public.conversation_global_overlay_frame(tenant,device_key,source_name,tool_name,provider_name) f;
 RETURN QUERY SELECT m.* FROM public.conversation_global_frame_map(tenant,device_key,source_name,tool_name,provider_name,key_values,mode,raw_frame,canonical_frame) m;
END $membership_frame$;
REVOKE ALL ON FUNCTION public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer) FROM PUBLIC;
