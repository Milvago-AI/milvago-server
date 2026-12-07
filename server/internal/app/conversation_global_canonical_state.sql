-- Canonical deltas are a private intermediate, never an ingest/replay format.
CREATE OR REPLACE FUNCTION public.apply_conversation_global_canonical_deltas_core(tenant uuid,envelope jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
DECLARE inputs jsonb; captured jsonb; desired jsonb; active_generation bigint; active_phase text; devices uuid[]; deleted_root record; changed_roots bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation canonical scope denied';
 END IF;
 IF jsonb_typeof(envelope)<>'object' OR pg_column_size(envelope)>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical envelope';
 END IF;
 IF octet_length(jsonb_send(envelope))>8388608
 OR NOT (envelope ?& ARRAY['phase','generation','deltas'])
 OR EXISTS(SELECT 1 FROM jsonb_object_keys(envelope) k(name) WHERE k.name NOT IN ('phase','generation','deltas'))
 OR jsonb_typeof(envelope->'phase') IS DISTINCT FROM 'string'
 OR coalesce(jsonb_typeof(envelope->'generation'),'null') NOT IN ('number','null')
 OR jsonb_typeof(envelope->'deltas') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical envelope fields';
 END IF;
 SELECT e.generation,e.phase INTO active_generation,active_phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle');
 IF envelope->>'phase' IS DISTINCT FROM active_phase OR (envelope->>'generation')::bigint IS DISTINCT FROM active_generation THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='canonical envelope epoch changed';
 END IF;
 inputs:=envelope->'deltas';
 IF jsonb_array_length(inputs)>256 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='canonical delta batch exceeds bound';
 END IF;
 IF jsonb_array_length(inputs)=0 THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(inputs) v(value) WHERE jsonb_typeof(v.value)<>'object') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical delta record';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(inputs) v(value)
 WHERE EXISTS(SELECT 1 FROM jsonb_object_keys(v.value) k(name) WHERE k.name NOT IN ('device_id','source','tool','provider','canonical_key','side','raw_delta','message_delta','previous_members','previous_messages'))
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['device_id','source','tool','provider','canonical_key']) k(name) WHERE jsonb_typeof(v.value->k.name) IS DISTINCT FROM 'string')
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['side','raw_delta','message_delta','previous_members','previous_messages']) k(name) WHERE jsonb_typeof(v.value->k.name) IS DISTINCT FROM 'number')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical delta field type';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint) WHERE
 (i.device_id IS NOT NULL AND i.source='browser' AND i.tool IS NOT NULL AND octet_length(i.tool)<=1024
 AND i.provider IN ('chatgpt.com','chat.openai.com') AND i.canonical_key IS NOT NULL AND octet_length(i.canonical_key)<=4096
 AND (i.canonical_key LIKE 'conv:%' OR i.canonical_key LIKE 'corr:%' OR i.canonical_key LIKE 'event:%')
 AND i.previous_members BETWEEN 0 AND 64 AND i.previous_messages BETWEEN 0 AND i.previous_members
 AND i.raw_delta BETWEEN -64 AND 64 AND i.message_delta BETWEEN -64 AND 64
 AND (i.previous_members::numeric+i.raw_delta::numeric) BETWEEN 0 AND 64
 AND (i.previous_messages::numeric+i.message_delta::numeric) BETWEEN 0 AND (i.previous_members::numeric+i.raw_delta::numeric)
 AND (i.previous_members>0 OR i.raw_delta>0)
 AND ((active_phase='idle' AND i.side=0) OR (active_phase='preparing' AND i.side IN (0,1)) OR (active_phase='committed' AND i.side=1))) IS NOT TRUE)
 OR (SELECT count(DISTINCT (i.device_id,i.source,i.tool,i.provider,i.canonical_key,i.side)) FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint))<>jsonb_array_length(inputs)
 OR (SELECT count(DISTINCT i.device_id) FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint))>64 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical delta state';
 END IF;
 SELECT array_agg(DISTINCT i.device_id ORDER BY i.device_id) INTO devices FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint);
 IF NOT public.conversation_global_locks_held(tenant,devices) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='canonical coordination missing';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint) LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.canonical_key LIMIT 1) b ON true LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_global_stage o WHERE o.organization_id=tenant AND o.device_id=i.device_id AND o.source=i.source AND o.tool=i.tool AND o.provider=i.provider AND o.initial_key=i.canonical_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_global_stage n WHERE n.organization_id=tenant AND n.device_id=i.device_id AND n.source=i.source AND n.tool=i.tool AND n.provider=i.provider AND n.initial_key=i.canonical_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 WHERE b.staged_generation IS NOT NULL AND (active_phase NOT IN ('preparing','committed')
 OR b.staged_generation IS DISTINCT FROM active_generation OR o.initial_key IS NULL OR n.initial_key IS NULL))
 OR EXISTS(SELECT 1 FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint) LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.canonical_key LIMIT 1) b ON true
 CROSS JOIN LATERAL (SELECT 1 FROM public.readmodel_conversation_global_stage s
 WHERE s.organization_id=tenant AND s.device_id=i.device_id AND s.source=i.source AND s.tool=i.tool AND s.provider=i.provider AND s.initial_key=i.canonical_key
 AND (b.staged_generation IS NULL OR s.generation IS DISTINCT FROM b.staged_generation) LIMIT 1) invalid_stage) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='prior canonical stage incomplete';
 END IF;
 WITH keys AS MATERIALIZED (SELECT DISTINCT i.device_id,i.source,i.tool,i.provider,i.canonical_key FROM jsonb_to_recordset(inputs) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint)), expanded AS (
 SELECT k.device_id,k.source,k.tool,k.provider,k.canonical_key,v.side,coalesce(d.raw_delta,0) AS raw_delta,coalesce(d.message_delta,0) AS message_delta,
 coalesce(d.previous_members,0) AS previous_members,coalesce(d.previous_messages,0) AS previous_messages
 FROM keys k CROSS JOIN (VALUES(0),(1)) v(side)
 LEFT JOIN jsonb_to_recordset(inputs) AS d(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint) ON d.device_id=k.device_id AND d.source=k.source AND d.tool=k.tool AND d.provider=k.provider AND d.canonical_key=k.canonical_key AND d.side=v.side
 WHERE (active_phase='idle' AND v.side=0) OR active_phase='preparing' OR (active_phase='committed' AND v.side=1)
 ), baselines AS (
 SELECT i.*,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.raw_count ELSE s.raw_count END,0) AS baseline_raw_count,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.message_raw_count ELSE s.message_raw_count END,0) AS baseline_message_count,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at ELSE s.first_at END AS baseline_first_at,
 coalesce(b.raw_count,0) AS base_raw_count,coalesce(b.message_raw_count,0) AS base_message_count,b.first_at AS base_first_at,
 b.staged_generation IS NOT NULL AS was_staged,b.initial_key IS NOT NULL AS base_exists
 FROM expanded i LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.canonical_key LIMIT 1) b ON true LEFT JOIN LATERAL (SELECT s.* FROM public.readmodel_conversation_global_stage s WHERE s.organization_id=tenant AND s.device_id=i.device_id AND s.source=i.source AND s.tool=i.tool AND s.provider=i.provider AND s.initial_key=i.canonical_key AND s.generation=b.staged_generation AND s.side=i.side LIMIT 1) s ON true
 ) SELECT jsonb_agg(to_jsonb(b) ORDER BY device_id,source,tool,provider,canonical_key,side) INTO captured FROM baselines b;
 IF pg_column_size(captured)>33554432 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='captured canonical state exceeds bound';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean) WHERE
 i.baseline_raw_count<i.previous_members OR i.baseline_message_count<i.previous_messages
 OR (i.baseline_raw_count::numeric+i.raw_delta::numeric) NOT BETWEEN 0 AND 9223372036854775807
 OR (i.baseline_message_count::numeric+i.message_delta::numeric) NOT BETWEEN 0 AND (i.baseline_raw_count::numeric+i.raw_delta::numeric)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='canonical previous members or target counts invalid';
 END IF;
 WITH counts AS MATERIALIZED (
 SELECT i.*,i.baseline_raw_count+i.raw_delta AS desired_raw_count,i.baseline_message_count+i.message_delta AS desired_message_count FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean)
 ), targets AS MATERIALIZED (
 SELECT c.*,bool_or(c.base_exists OR c.desired_raw_count>0) OVER(PARTITION BY c.device_id,c.source,c.tool,c.provider,c.canonical_key) AS materialize_key FROM counts c
 ) SELECT jsonb_agg(to_jsonb(t)||jsonb_build_object('desired_first_at',r.first_at,'minimum_valid',
 t.desired_raw_count=0 OR (r.first_at IS NOT NULL AND (r.generation IS NULL OR (a.staged_generation=r.generation AND o.initial_key IS NOT NULL AND n.initial_key IS NOT NULL))))
 ORDER BY t.device_id,t.source,t.tool,t.provider,t.canonical_key,t.side) INTO desired
 FROM targets t LEFT JOIN LATERAL (
 SELECT c.initial_key,c.first_at,c.generation FROM (
 (SELECT b.initial_key,b.first_at,NULL::bigint AS generation FROM public.readmodel_conversation_raw b
 WHERE t.desired_raw_count>0 AND b.organization_id=tenant AND b.device_id=t.device_id AND b.source=t.source AND b.tool=t.tool AND b.provider=t.provider
 AND b.normalized_key=t.canonical_key AND b.staged_generation IS NULL AND b.head_count>0 ORDER BY b.first_at,b.initial_key LIMIT 1)
 UNION ALL
 (SELECT s.initial_key,s.first_at,s.generation FROM public.readmodel_conversation_raw_stage s
 WHERE t.desired_raw_count>0 AND active_phase IN ('preparing','committed')
 AND s.organization_id=tenant AND s.device_id=t.device_id AND s.source=t.source AND s.tool=t.tool AND s.provider=t.provider
 AND s.generation=active_generation AND s.side=t.side AND s.normalized_key=t.canonical_key AND s.head_count>0 ORDER BY s.first_at,s.initial_key LIMIT 1)
 ) c ORDER BY c.first_at,c.initial_key LIMIT 1
 ) r ON true
 -- A candidate guard must stay a bounded PK probe, including with empty stats.
 LEFT JOIN LATERAL (SELECT a.staged_generation FROM public.readmodel_conversation_raw a
 WHERE a.organization_id=tenant AND a.device_id=t.device_id AND a.source=t.source AND a.tool=t.tool AND a.provider=t.provider AND a.initial_key=r.initial_key LIMIT 1) a ON true
 LEFT JOIN LATERAL (SELECT o.initial_key FROM public.readmodel_conversation_raw_stage o
 WHERE o.organization_id=tenant AND o.device_id=t.device_id AND o.source=t.source AND o.tool=t.tool AND o.provider=t.provider AND o.initial_key=r.initial_key AND o.generation=r.generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.initial_key FROM public.readmodel_conversation_raw_stage n
 WHERE n.organization_id=tenant AND n.device_id=t.device_id AND n.source=t.source AND n.tool=t.tool AND n.provider=t.provider AND n.initial_key=r.initial_key AND n.generation=r.generation AND n.side=1 LIMIT 1) n ON true;
 IF pg_column_size(desired)>33554432 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='desired canonical state exceeds bound';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean) WHERE i.minimum_valid IS NOT TRUE) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='canonical positive count has no valid minimum';
 END IF;
 IF active_phase IN ('idle','committed') THEN
  FOR deleted_root IN SELECT i.device_id,i.source,i.tool,i.provider,i.canonical_key FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean)
  WHERE (active_phase='idle' OR NOT i.was_staged) AND i.base_exists AND i.desired_raw_count=0 LOOP
   DELETE FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant
   AND b.device_id=deleted_root.device_id AND b.source=deleted_root.source AND b.tool=deleted_root.tool AND b.provider=deleted_root.provider AND b.initial_key=deleted_root.canonical_key;
   GET DIAGNOSTICS changed_roots=ROW_COUNT;
   IF changed_roots<>1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='canonical zero root disappeared during publication';
   END IF;
  END LOOP;
  INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.canonical_key,i.desired_first_at,i.desired_raw_count,i.desired_message_count FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean)
  WHERE (active_phase='idle' OR NOT i.was_staged) AND i.desired_raw_count>0 AND (NOT i.base_exists OR (i.baseline_first_at,i.baseline_raw_count,i.baseline_message_count) IS DISTINCT FROM (i.desired_first_at,i.desired_raw_count,i.desired_message_count))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key) DO UPDATE SET first_at=excluded.first_at,raw_count=excluded.raw_count,message_raw_count=excluded.message_raw_count;
 END IF;
 IF active_phase IN ('preparing','committed') THEN
  INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,staged_generation)
  SELECT DISTINCT tenant,i.device_id,i.source,i.tool,i.provider,i.canonical_key,active_generation FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean) WHERE active_phase='preparing' AND NOT i.was_staged AND i.materialize_key
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key) DO UPDATE SET staged_generation=excluded.staged_generation;
  INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.canonical_key,active_generation,0,i.desired_first_at,i.desired_raw_count,i.desired_message_count
  FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean) WHERE i.materialize_key AND active_phase='preparing' AND i.side=0
  AND (NOT i.was_staged OR (i.baseline_first_at,i.baseline_raw_count,i.baseline_message_count) IS DISTINCT FROM (i.desired_first_at,i.desired_raw_count,i.desired_message_count))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key,generation,side) DO UPDATE SET first_at=excluded.first_at,raw_count=excluded.raw_count,message_raw_count=excluded.message_raw_count;
  INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.canonical_key,active_generation,1,i.desired_first_at,i.desired_raw_count,i.desired_message_count FROM jsonb_to_recordset(desired) AS i(device_id uuid,source text,tool text,provider text,canonical_key text,side smallint,raw_delta bigint,message_delta bigint,previous_members bigint,previous_messages bigint,baseline_raw_count bigint,baseline_message_count bigint,baseline_first_at timestamptz,base_raw_count bigint,base_message_count bigint,base_first_at timestamptz,was_staged boolean,base_exists boolean,desired_raw_count bigint,desired_message_count bigint,materialize_key boolean,desired_first_at timestamptz,minimum_valid boolean)
  WHERE i.materialize_key AND i.side=1 AND (active_phase='preparing' OR i.was_staged)
  AND (NOT i.was_staged OR (i.baseline_first_at,i.baseline_raw_count,i.baseline_message_count) IS DISTINCT FROM (i.desired_first_at,i.desired_raw_count,i.desired_message_count))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key,generation,side) DO UPDATE SET first_at=excluded.first_at,raw_count=excluded.raw_count,message_raw_count=excluded.message_raw_count;
 END IF;
END
$fn$;
REVOKE ALL ON FUNCTION public.apply_conversation_global_canonical_deltas_core(uuid,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.apply_conversation_global_canonical_deltas(tenant uuid,envelope jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 PERFORM public.apply_conversation_global_canonical_deltas_core(tenant,envelope);
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation canonical state failed';
END
$fn$;
REVOKE ALL ON FUNCTION public.apply_conversation_global_canonical_deltas(uuid,jsonb) FROM PUBLIC;

-- Repeated chunks share the caller's writing xid instead of creating one each.
-- The eventual source publisher owns the single public error-redaction boundary.
CREATE OR REPLACE FUNCTION public.apply_conversation_global_states_core(tenant uuid,states jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
DECLARE changes jsonb;
BEGIN
 changes:=public.stage_conversation_global_raw_states_core(tenant,states);
 PERFORM public.apply_conversation_global_canonical_deltas_core(tenant,changes);
END
$fn$;
REVOKE ALL ON FUNCTION public.apply_conversation_global_states_core(uuid,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.apply_conversation_global_states(tenant uuid,states jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 PERFORM public.apply_conversation_global_states_core(tenant,states);
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation state publication failed';
END
$fn$;
REVOKE ALL ON FUNCTION public.apply_conversation_global_states(uuid,jsonb) FROM PUBLIC;
