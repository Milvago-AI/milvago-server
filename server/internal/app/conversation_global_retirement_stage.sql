-- Process keys rather than whole source hours: a busy hour must not become an
-- indivisible retention transaction. Both views are derived from published
-- hourly heads; final retirement must drain that day's source markers first.
CREATE OR REPLACE FUNCTION public.lock_conversation_global_retirement_stage(tenant uuid,lease uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $lock_stage$
BEGIN
 IF NOT coalesce(public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]),false) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement parent coordinator missing';
 END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('milvago.global-conversation/staging/'||tenant::text,0)) THEN RETURN false; END IF;
 RETURN pg_try_advisory_xact_lock(hashtextextended('milvago.global-conversation/staging-token/'||tenant::text||'/'||lease::text,0));
END $lock_stage$;

-- A shared preparer serializes its seek cursor and owns a transaction-scoped
-- token. Per-device coordinators then isolate its model changes from publishers.
-- Neither lock creates a persistent intent that could fence unrelated devices.
CREATE OR REPLACE FUNCTION public.require_conversation_global_retirement_stage(tenant uuid,lease uuid)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $require_stage$
DECLARE coordinator bigint; shared_preparer boolean;
BEGIN
 IF NOT coalesce(public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]),false) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement parent coordinator missing';
 END IF;
 WITH required AS (
  SELECT hashtextextended(v.name,0) AS key FROM unnest(ARRAY[
   'milvago.global-conversation/staging/'||tenant::text,
   'milvago.global-conversation/staging-token/'||tenant::text||'/'||lease::text]) v(name)
 ) SELECT bool_and(EXISTS(SELECT 1 FROM pg_locks l WHERE l.locktype='advisory'
 AND l.pid=pg_backend_pid() AND l.granted AND l.objsubid=1 AND l.mode='ExclusiveLock'
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND l.classid=((r.key>>32)&4294967295)::oid AND l.objid=(r.key&4294967295)::oid))
 INTO shared_preparer FROM required r;
 IF shared_preparer THEN RETURN; END IF;
 -- Preserve the exclusive preparation entry for controlled owner maintenance.
 coordinator:=hashtextextended('milvago.global-conversation/org/'||tenant::text,0);
 IF NOT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND objsubid=1 AND mode='ExclusiveLock'
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND classid=((coordinator>>32)&4294967295)::oid AND objid=(coordinator&4294967295)::oid) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement staging coordinator missing';
 END IF;
 PERFORM 1 FROM public.conversation_global_retirement_intent i
 WHERE i.organization_id=tenant AND i.lease_token=lease AND i.lease_until>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='active global retirement lease missing'; END IF;
END $require_stage$;
REVOKE ALL ON FUNCTION public.lock_conversation_global_retirement_stage(uuid,uuid),
 public.require_conversation_global_retirement_stage(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.stage_conversation_global_retirement_keys(tenant uuid,lease uuid,keys jsonb)
RETURNS integer LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $stage$
DECLARE active_generation bigint; active_phase text; retired_day timestamptz; coordinator bigint;
 devices uuid[]; pinned integer; claimed integer; item record; states jsonb:='[]'::jsonb; candidate jsonb; applied integer:=0;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global retirement organization scope mismatch';
 END IF;
 IF jsonb_typeof(keys)<>'array' OR pg_column_size(keys)>1048576 OR octet_length(jsonb_send(keys))>1048576 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement key batch';
 END IF;
 IF jsonb_array_length(keys) NOT BETWEEN 1 AND 64 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement key count';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(keys) v(value) WHERE jsonb_typeof(v.value)<>'object') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement key record';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(keys) v(value)
 WHERE EXISTS(SELECT 1 FROM jsonb_object_keys(v.value) k(name) WHERE k.name NOT IN ('device_id','source','tool','provider','initial_key'))
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['device_id','source','tool','provider','initial_key']) k(name) WHERE jsonb_typeof(v.value->k.name) IS DISTINCT FROM 'string')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement key field';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(keys) k(device_id uuid,source text,tool text,provider text,initial_key text)
 WHERE (k.device_id IS NOT NULL AND k.source='browser' AND octet_length(k.tool)<=1024
 AND k.provider IN ('chatgpt.com','chat.openai.com') AND octet_length(k.initial_key)<=4096
 AND (k.initial_key LIKE 'conv:%' OR k.initial_key LIKE 'corr:%' OR k.initial_key LIKE 'event:%')) IS NOT TRUE)
 OR (SELECT count(DISTINCT (device_id,source,tool,provider,initial_key)) FROM jsonb_to_recordset(keys) k(device_id uuid,source text,tool text,provider text,initial_key text))<>jsonb_array_length(keys) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global retirement key scope';
 END IF;
 PERFORM public.require_conversation_global_retirement_stage(tenant,lease);
 SELECT e.generation,e.phase,e.retiring_day INTO active_generation,active_phase,retired_day
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 IF active_phase IS DISTINCT FROM 'preparing' OR active_generation IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement epoch is not preparing';
 END IF;
 SELECT array_agg(DISTINCT k.device_id ORDER BY k.device_id) INTO devices
 FROM jsonb_to_recordset(keys) k(device_id uuid,source text,tool text,provider text,initial_key text);
 SELECT count(*) INTO pinned FROM public.readmodel_lock_devices(tenant,devices,true);
 IF pinned<>cardinality(devices) THEN RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='global retirement device unavailable'; END IF;
 SELECT count(*) INTO claimed FROM public.try_conversation_global_devices(tenant,devices,64);
 IF claimed<>cardinality(devices) THEN RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='global retirement device coordinator unavailable'; END IF;
 -- Missing alias roots are legitimate when the retired correlation had no
 -- unbound opening. A published opening without a root is never a zero state.
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(keys) k(device_id uuid,source text,tool text,provider text,initial_key text)
 LEFT JOIN LATERAL (SELECT b.initial_key FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=tenant AND b.device_id=k.device_id AND b.source=k.source AND b.tool=k.tool AND b.provider=k.provider AND b.initial_key=k.initial_key LIMIT 1) b ON true
 JOIN LATERAL (SELECT 1 FROM public.readmodel_conversation_starts h
 WHERE b.initial_key IS NULL AND h.organization_id=tenant AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key LIMIT 1) missing_root ON true) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement raw coverage missing';
 END IF;
 FOR item IN
 WITH wanted AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset(keys) k(device_id uuid,source text,tool text,provider text,initial_key text)
 ), current_states AS (
 SELECT k.*,b.staged_generation,o.initial_key AS old_key,n.initial_key AS new_key,
 CASE WHEN b.staged_generation IS NULL THEN b.normalized_key ELSE o.normalized_key END AS old_normalized,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at ELSE o.first_at END AS old_first,
 CASE WHEN b.staged_generation IS NULL THEN b.head_count ELSE o.head_count END AS old_heads,
 CASE WHEN b.staged_generation IS NULL THEN b.message_head_count ELSE o.message_head_count END AS old_messages,
 CASE WHEN b.staged_generation IS NULL THEN b.head_count-r.heads ELSE n.head_count END AS new_heads,
 CASE WHEN b.staged_generation IS NULL THEN b.message_head_count-r.messages ELSE n.message_head_count END AS new_messages,
 m.first_at AS new_first,
 CASE WHEN k.initial_key LIKE 'corr:%' THEN coalesce('conv:'||c.conversation_id,k.initial_key) ELSE k.initial_key END AS new_normalized
 FROM wanted k
 JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=k.device_id AND b.source=k.source AND b.tool=k.tool AND b.provider=k.provider AND b.initial_key=k.initial_key LIMIT 1) b ON true
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=tenant AND o.device_id=k.device_id AND o.source=k.source AND o.tool=k.tool AND o.provider=k.provider AND o.initial_key=k.initial_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=tenant AND n.device_id=k.device_id AND n.source=k.source AND n.tool=k.tool AND n.provider=k.provider AND n.initial_key=k.initial_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 LEFT JOIN LATERAL (SELECT count(*)::bigint AS heads,count(*) FILTER(WHERE h.has_messages)::bigint AS messages
 FROM (SELECT h.has_messages FROM public.readmodel_conversation_starts h
 WHERE b.staged_generation IS NULL AND h.organization_id=tenant AND h.device_id=k.device_id
 AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
 -- The first_at/hour constraint and unique hourly key cap this complete day
 -- at 24 heads. Keep the full key order visible to the planner: a time-first
 -- index otherwise walks unrelated keys even when few heap rows are fetched.
 AND (h.organization_id,h.device_id,h.source,h.tool,h.provider,h.initial_key,h.first_at)
  >=(tenant,k.device_id,k.source,k.tool,k.provider,k.initial_key,retired_day)
 AND (h.organization_id,h.device_id,h.source,h.tool,h.provider,h.initial_key,h.first_at)
  <(tenant,k.device_id,k.source,k.tool,k.provider,k.initial_key,retired_day+interval '24 hours')
 ORDER BY h.source,h.tool,h.provider,h.initial_key,h.first_at,h.bucket_start LIMIT 24) h
 ) r ON b.staged_generation IS NULL
 LEFT JOIN LATERAL (SELECT min(v.first_at) AS first_at FROM (
  (SELECT h.first_at FROM public.readmodel_conversation_starts h
   WHERE h.organization_id=tenant AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
   AND h.first_at<retired_day ORDER BY h.first_at,h.bucket_start LIMIT 1)
  UNION ALL
  (SELECT h.first_at FROM public.readmodel_conversation_starts h
   WHERE h.organization_id=tenant AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
   AND h.first_at>=retired_day+interval '24 hours' ORDER BY h.first_at,h.bucket_start LIMIT 1)
 ) v) m ON true
 LEFT JOIN LATERAL (SELECT h.conversation_id FROM public.readmodel_conversation_correlations h
 WHERE k.initial_key LIKE 'corr:%' AND h.organization_id=tenant AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.correlation_id=substr(k.initial_key,6)
 AND (h.bucket_start<retired_day OR h.bucket_start>=retired_day+interval '24 hours') ORDER BY h.conversation_id,h.bucket_start LIMIT 1) c ON true
 )
 SELECT jsonb_build_object('device_id',device_id,'source',source,'tool',tool,'provider',provider,'initial_key',initial_key,
 'old_normalized_key',old_normalized,'old_first_at',old_first,'old_head_count',old_heads,'old_message_head_count',old_messages,
 'new_normalized_key',CASE WHEN new_heads>0 THEN new_normalized END,'new_first_at',CASE WHEN new_heads>0 THEN new_first END,'new_head_count',new_heads,'new_message_head_count',new_messages) AS value,
 staged_generation IS NOT NULL AND (staged_generation IS DISTINCT FROM active_generation OR old_key IS NULL OR new_key IS NULL) AS invalid_prior
 FROM current_states ORDER BY device_id,source,tool,provider,initial_key LOOP
  IF item.invalid_prior THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global retirement prior stage is incomplete'; END IF;
  candidate:=states||jsonb_build_array(item.value);
  IF pg_column_size(candidate)>1048576 OR octet_length(jsonb_send(candidate))>1048576 THEN
   IF jsonb_array_length(states)=0 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='global retirement state exceeds bound'; END IF;
   PERFORM public.apply_conversation_global_states_core(tenant,states);
   states:=jsonb_build_array(item.value);
  ELSE states:=candidate;
  END IF;
  applied:=applied+1;
 END LOOP;
 IF jsonb_array_length(states)>0 THEN PERFORM public.apply_conversation_global_states_core(tenant,states); END IF;
 RETURN applied;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation retirement staging failed';
END $stage$;
REVOKE ALL ON FUNCTION public.stage_conversation_global_retirement_keys(uuid,uuid,jsonb) FROM PUBLIC;
