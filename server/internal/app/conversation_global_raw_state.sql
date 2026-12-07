-- Owner-only component: the enclosing publisher must apply returned canonical
-- deltas in the same transaction before acknowledging any source marker.
CREATE OR REPLACE FUNCTION public.stage_conversation_global_raw_states_core(tenant uuid,states jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
DECLARE active_generation bigint; active_phase text; active_retiring_day timestamptz; devices uuid[]; captured jsonb; result jsonb; deleted_root record; changed_roots bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation raw scope denied';
 END IF;
 IF jsonb_typeof(states)<>'array' OR pg_column_size(states)>1048576 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw batch';
 END IF;
 IF octet_length(jsonb_send(states))>1048576 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw batch';
 END IF;
 IF jsonb_array_length(states)>64 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw batch';
 END IF;
 SELECT e.generation,e.phase,e.retiring_day INTO active_generation,active_phase,active_retiring_day
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle');
 IF jsonb_array_length(states)=0 THEN
  RETURN jsonb_build_object('phase',active_phase,'generation',active_generation,'deltas','[]'::jsonb);
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(states) v(value) WHERE jsonb_typeof(v.value)<>'object') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw record';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(states) v(value)
  WHERE EXISTS(SELECT 1 FROM jsonb_object_keys(v.value) k(name) WHERE k.name NOT IN ('device_id','source','tool','provider','initial_key','old_normalized_key','old_first_at','old_head_count','old_message_head_count','new_normalized_key','new_first_at','new_head_count','new_message_head_count'))
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['device_id','source','tool','provider','initial_key']) k(name) WHERE jsonb_typeof(v.value->k.name) IS DISTINCT FROM 'string')
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['old_normalized_key','old_first_at','new_normalized_key','new_first_at']) k(name) WHERE coalesce(jsonb_typeof(v.value->k.name),'null') NOT IN ('string','null'))
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['old_head_count','old_message_head_count','new_head_count','new_message_head_count']) k(name) WHERE jsonb_typeof(v.value->k.name) IS DISTINCT FROM 'number')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw field type';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint)
 WHERE (i.device_id IS NOT NULL AND i.source='browser' AND i.tool IS NOT NULL AND octet_length(i.tool)<=1024
 AND i.provider IN ('chatgpt.com','chat.openai.com') AND i.initial_key IS NOT NULL AND octet_length(i.initial_key)<=4096
 AND (i.initial_key LIKE 'conv:%' OR i.initial_key LIKE 'corr:%' OR i.initial_key LIKE 'event:%')
 AND (i.old_head_count>=0 AND i.old_message_head_count BETWEEN 0 AND i.old_head_count
 AND ((i.old_head_count=0 AND i.old_normalized_key IS NULL AND i.old_first_at IS NULL)
 OR (i.old_head_count>0 AND i.old_first_at IS NOT NULL AND isfinite(i.old_first_at) AND i.old_normalized_key IS NOT NULL
 AND octet_length(i.old_normalized_key)<=4096
 AND ((i.initial_key LIKE 'corr:%' AND (i.old_normalized_key=i.initial_key OR i.old_normalized_key LIKE 'conv:%'))
 OR (i.initial_key NOT LIKE 'corr:%' AND i.old_normalized_key=i.initial_key))))) AND (i.new_head_count>=0 AND i.new_message_head_count BETWEEN 0 AND i.new_head_count
 AND ((i.new_head_count=0 AND i.new_normalized_key IS NULL AND i.new_first_at IS NULL)
 OR (i.new_head_count>0 AND i.new_first_at IS NOT NULL AND isfinite(i.new_first_at) AND i.new_normalized_key IS NOT NULL
 AND octet_length(i.new_normalized_key)<=4096
 AND ((i.initial_key LIKE 'corr:%' AND (i.new_normalized_key=i.initial_key OR i.new_normalized_key LIKE 'conv:%'))
 OR (i.initial_key NOT LIKE 'corr:%' AND i.new_normalized_key=i.initial_key)))))) IS NOT TRUE)
 OR (SELECT count(DISTINCT (i.device_id,i.source,i.tool,i.provider,i.initial_key)) FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint))<>jsonb_array_length(states)
 OR EXISTS(SELECT 1 FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint) WHERE
 (active_phase='idle' AND (i.old_normalized_key,i.old_first_at,i.old_head_count,i.old_message_head_count) IS DISTINCT FROM (i.new_normalized_key,i.new_first_at,i.new_head_count,i.new_message_head_count))
 OR (active_phase='preparing' AND ((i.old_head_count::numeric-i.new_head_count::numeric) NOT BETWEEN 0 AND 24
 OR (i.old_message_head_count::numeric-i.new_message_head_count::numeric) NOT BETWEEN 0 AND (i.old_head_count::numeric-i.new_head_count::numeric)
 OR (i.new_head_count>0 AND i.new_first_at<i.old_first_at)))
 OR (active_phase IN ('preparing','committed') AND i.new_head_count>0
 AND i.new_first_at>=active_retiring_day AND i.new_first_at<active_retiring_day+interval '24 hours')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation raw state';
 END IF;
 SELECT array_agg(DISTINCT i.device_id ORDER BY i.device_id) INTO devices FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint);
 IF NOT public.conversation_global_locks_held(tenant,devices) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation raw coordination missing';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint) LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.initial_key LIMIT 1) b ON true LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=tenant AND o.device_id=i.device_id AND o.source=i.source AND o.tool=i.tool AND o.provider=i.provider AND o.initial_key=i.initial_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=tenant AND n.device_id=i.device_id AND n.source=i.source AND n.tool=i.tool AND n.provider=i.provider AND n.initial_key=i.initial_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 WHERE b.staged_generation IS NOT NULL AND (active_phase NOT IN ('preparing','committed')
 OR active_generation IS DISTINCT FROM b.staged_generation OR o.initial_key IS NULL OR n.initial_key IS NULL))
 OR EXISTS(SELECT 1 FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint) LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.initial_key LIMIT 1) b ON true
 CROSS JOIN LATERAL (SELECT 1 FROM public.readmodel_conversation_raw_stage s
 WHERE s.organization_id=tenant AND s.device_id=i.device_id AND s.source=i.source AND s.tool=i.tool AND s.provider=i.provider AND s.initial_key=i.initial_key
 AND (b.staged_generation IS NULL OR s.generation IS DISTINCT FROM b.staged_generation) LIMIT 1) invalid_stage) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation prior raw stage incomplete';
 END IF;
 SELECT jsonb_agg(to_jsonb(i)||jsonb_build_object('previous_old_normalized_key',CASE WHEN b.staged_generation IS NULL THEN b.normalized_key ELSE o.normalized_key END,'previous_old_first_at',CASE WHEN b.staged_generation IS NULL THEN b.first_at ELSE o.first_at END,'previous_old_head_count',coalesce(CASE WHEN b.staged_generation IS NULL THEN b.head_count ELSE o.head_count END,0),'previous_old_message_head_count',coalesce(CASE WHEN b.staged_generation IS NULL THEN b.message_head_count ELSE o.message_head_count END,0),'previous_new_normalized_key',CASE WHEN b.staged_generation IS NULL THEN b.normalized_key ELSE n.normalized_key END,'previous_new_first_at',CASE WHEN b.staged_generation IS NULL THEN b.first_at ELSE n.first_at END,'previous_new_head_count',coalesce(CASE WHEN b.staged_generation IS NULL THEN b.head_count ELSE n.head_count END,0),'previous_new_message_head_count',coalesce(CASE WHEN b.staged_generation IS NULL THEN b.message_head_count ELSE n.message_head_count END,0),'was_staged',b.staged_generation IS NOT NULL,'base_exists',b.initial_key IS NOT NULL) ORDER BY i.device_id,i.source,i.tool,i.provider,i.initial_key) INTO captured
 FROM jsonb_to_recordset(states) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint) LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=i.device_id AND b.source=i.source AND b.tool=i.tool AND b.provider=i.provider AND b.initial_key=i.initial_key LIMIT 1) b ON true LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=tenant AND o.device_id=i.device_id AND o.source=i.source AND o.tool=i.tool AND o.provider=i.provider AND o.initial_key=i.initial_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=tenant AND n.device_id=i.device_id AND n.source=i.source AND n.tool=i.tool AND n.provider=i.provider AND n.initial_key=i.initial_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true;
 IF pg_column_size(captured)>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='global conversation captured state exceeds bound';
 END IF;
 IF active_phase IN ('idle','committed') THEN
  -- Cold zero-root deletion uses exact PK statements; a DELETE USING join can
  -- otherwise choose a retained-scope scan even for a tiny input set.
  FOR deleted_root IN SELECT i.device_id,i.source,i.tool,i.provider,i.initial_key FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean)
  WHERE (active_phase='idle' OR NOT i.was_staged) AND i.base_exists AND (CASE WHEN active_phase='idle' THEN i.old_head_count ELSE i.new_head_count END)=0 LOOP
   DELETE FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant
   AND b.device_id=deleted_root.device_id AND b.source=deleted_root.source AND b.tool=deleted_root.tool AND b.provider=deleted_root.provider AND b.initial_key=deleted_root.initial_key;
   GET DIAGNOSTICS changed_roots=ROW_COUNT;
   IF changed_roots<>1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='raw zero root disappeared during publication';
   END IF;
  END LOOP;
  INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.initial_key,CASE WHEN active_phase='idle' THEN i.old_normalized_key ELSE i.new_normalized_key END,CASE WHEN active_phase='idle' THEN i.old_first_at ELSE i.new_first_at END,CASE WHEN active_phase='idle' THEN i.old_head_count ELSE i.new_head_count END,CASE WHEN active_phase='idle' THEN i.old_message_head_count ELSE i.new_message_head_count END
  FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean)
  WHERE (active_phase='idle' OR NOT i.was_staged) AND (CASE WHEN active_phase='idle' THEN i.old_head_count ELSE i.new_head_count END)>0
  AND (NOT i.base_exists OR (CASE WHEN active_phase='idle' THEN i.previous_old_normalized_key ELSE i.previous_new_normalized_key END,CASE WHEN active_phase='idle' THEN i.previous_old_first_at ELSE i.previous_new_first_at END,CASE WHEN active_phase='idle' THEN i.previous_old_head_count ELSE i.previous_new_head_count END,CASE WHEN active_phase='idle' THEN i.previous_old_message_head_count ELSE i.previous_new_message_head_count END) IS DISTINCT FROM (CASE WHEN active_phase='idle' THEN i.old_normalized_key ELSE i.new_normalized_key END,CASE WHEN active_phase='idle' THEN i.old_first_at ELSE i.new_first_at END,CASE WHEN active_phase='idle' THEN i.old_head_count ELSE i.new_head_count END,CASE WHEN active_phase='idle' THEN i.old_message_head_count ELSE i.new_message_head_count END))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key) DO UPDATE SET normalized_key=excluded.normalized_key,first_at=excluded.first_at,
   head_count=excluded.head_count,message_head_count=excluded.message_head_count;
 END IF;
 -- Once committed, ordinary/folded keys stay ordinary so live ingestion cannot
 -- replenish the finite set awaiting stage cleanup.
 IF active_phase IN ('preparing','committed') THEN
  INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,staged_generation)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.initial_key,active_generation FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean) WHERE active_phase='preparing' AND NOT i.was_staged AND (i.base_exists OR (active_phase='preparing' AND i.old_head_count>0) OR i.new_head_count>0)
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key) DO UPDATE SET staged_generation=excluded.staged_generation;
  INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.initial_key,active_generation,0,i.old_normalized_key,i.old_first_at,i.old_head_count,i.old_message_head_count FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean) WHERE (i.base_exists OR (active_phase='preparing' AND i.old_head_count>0) OR i.new_head_count>0) AND active_phase='preparing' AND (NOT i.was_staged OR (i.previous_old_normalized_key,i.previous_old_first_at,i.previous_old_head_count,i.previous_old_message_head_count) IS DISTINCT FROM (i.old_normalized_key,i.old_first_at,i.old_head_count,i.old_message_head_count))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key,generation,side) DO UPDATE SET normalized_key=excluded.normalized_key,first_at=excluded.first_at,
   head_count=excluded.head_count,message_head_count=excluded.message_head_count;
  INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
  SELECT tenant,i.device_id,i.source,i.tool,i.provider,i.initial_key,active_generation,1,i.new_normalized_key,i.new_first_at,i.new_head_count,i.new_message_head_count FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean) WHERE (i.base_exists OR (active_phase='preparing' AND i.old_head_count>0) OR i.new_head_count>0) AND (active_phase='preparing' OR i.was_staged) AND (NOT i.was_staged OR (i.previous_new_normalized_key,i.previous_new_first_at,i.previous_new_head_count,i.previous_new_message_head_count) IS DISTINCT FROM (i.new_normalized_key,i.new_first_at,i.new_head_count,i.new_message_head_count))
  ON CONFLICT(organization_id,device_id,source,tool,provider,initial_key,generation,side) DO UPDATE SET normalized_key=excluded.normalized_key,first_at=excluded.first_at,
   head_count=excluded.head_count,message_head_count=excluded.message_head_count;
 END IF;
 WITH contributions AS MATERIALIZED (
 SELECT i.device_id,i.source,i.tool,i.provider,v.side,c.canonical_key,c.raw_delta,c.message_delta,c.previous_members,c.previous_messages
 FROM jsonb_to_recordset(captured) AS i(device_id uuid,source text,tool text,provider text,initial_key text,old_normalized_key text,old_first_at timestamptz,old_head_count bigint,old_message_head_count bigint,new_normalized_key text,new_first_at timestamptz,new_head_count bigint,new_message_head_count bigint,previous_old_normalized_key text,previous_old_first_at timestamptz,previous_old_head_count bigint,previous_old_message_head_count bigint,previous_new_normalized_key text,previous_new_first_at timestamptz,previous_new_head_count bigint,previous_new_message_head_count bigint,was_staged boolean,base_exists boolean)
 CROSS JOIN LATERAL (VALUES
  (0,i.old_normalized_key,i.old_head_count,i.old_message_head_count,i.previous_old_normalized_key,i.previous_old_head_count,i.previous_old_message_head_count),
  (1,i.new_normalized_key,i.new_head_count,i.new_message_head_count,i.previous_new_normalized_key,i.previous_new_head_count,i.previous_new_message_head_count)
 ) v(side,target_key,target_heads,target_messages,previous_key,previous_heads,previous_messages)
 CROSS JOIN LATERAL (VALUES
  (v.target_key,CASE WHEN v.target_heads>0 THEN 1::bigint ELSE 0::bigint END,CASE WHEN v.target_messages>0 THEN 1::bigint ELSE 0::bigint END,0::bigint,0::bigint),
  (v.previous_key,CASE WHEN v.previous_heads>0 THEN -1::bigint ELSE 0::bigint END,CASE WHEN v.previous_messages>0 THEN -1::bigint ELSE 0::bigint END,CASE WHEN v.previous_heads>0 THEN 1::bigint ELSE 0::bigint END,CASE WHEN v.previous_messages>0 THEN 1::bigint ELSE 0::bigint END)
 ) c(canonical_key,raw_delta,message_delta,previous_members,previous_messages)
 WHERE c.canonical_key IS NOT NULL AND ((active_phase='idle' AND v.side=0)
 OR active_phase='preparing' OR (active_phase='committed' AND v.side=1))
 ), grouped AS (
 SELECT device_id,source,tool,provider,side,canonical_key,sum(raw_delta)::bigint AS raw_delta,sum(message_delta)::bigint AS message_delta,
 sum(previous_members)::bigint AS previous_members,sum(previous_messages)::bigint AS previous_messages
 FROM contributions GROUP BY device_id,source,tool,provider,side,canonical_key
 ) SELECT jsonb_build_object('phase',active_phase,'generation',active_generation,
 'deltas',coalesce(jsonb_agg(to_jsonb(g) ORDER BY device_id,source,tool,provider,canonical_key,side),'[]'::jsonb)) INTO result FROM grouped g;
 IF pg_column_size(result)>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='global conversation raw deltas exceed bound';
 END IF;
 RETURN result;
END
$fn$;
REVOKE ALL ON FUNCTION public.stage_conversation_global_raw_states_core(uuid,jsonb) FROM PUBLIC;

-- The source publisher calls the core under its single outer error boundary.
-- This owner-only diagnostic entry keeps direct-call errors redacted.
CREATE OR REPLACE FUNCTION public.stage_conversation_global_raw_states(tenant uuid,states jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 RETURN public.stage_conversation_global_raw_states_core(tenant,states);
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation raw state failed';
END
$fn$;
REVOKE ALL ON FUNCTION public.stage_conversation_global_raw_states(uuid,jsonb) FROM PUBLIC;
