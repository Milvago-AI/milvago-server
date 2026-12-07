-- Only minimum conversation identifiers are retained per correlation/hour.
-- Opaque keys stay private to PostgreSQL; the publisher receives no key rows.
CREATE OR REPLACE FUNCTION public.rebuild_conversation_hours_retained_core(tenant uuid,device_keys uuid[],bucket_starts timestamptz[])
RETURNS void LANGUAGE plpgsql STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $publish$
DECLARE source_day timestamptz; source_end timestamptz; first_bucket timestamptz; last_bucket timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF array_ndims(device_keys)<>1 OR array_ndims(bucket_starts)<>1
  OR array_lower(device_keys,1)<>1 OR array_lower(bucket_starts,1)<>1
  OR cardinality(device_keys) NOT BETWEEN 1 AND 64 OR cardinality(device_keys)<>cardinality(bucket_starts) THEN
  RAISE EXCEPTION 'invalid conversation publication batch' USING ERRCODE='22023';
 END IF;
 source_day:=date_trunc('day',bucket_starts[1],'UTC');
 source_end:=source_day+interval '24 hours';
 IF EXISTS(SELECT 1 FROM unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE b.device IS NULL OR b.bucket IS NULL OR NOT isfinite(b.bucket)
  OR b.bucket<>date_trunc('hour',b.bucket,'UTC') OR date_trunc('day',b.bucket,'UTC')<>source_day)
  OR (SELECT count(DISTINCT (b.device,b.bucket)) FROM unnest(device_keys,bucket_starts) b(device,bucket))<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'invalid conversation publication scope' USING ERRCODE='22023';
 END IF;
 SELECT min(b.bucket),max(b.bucket)+interval '1 hour' INTO first_bucket,last_bucket
 FROM unnest(bucket_starts) b(bucket);
 -- A set lookup avoids repeating a full source-day scan per device under
 -- temporarily empty leaf statistics. Literal scalar bounds prune source leaves.
 -- Full joins keep the old/new diff setwise even when both sets estimate one row.
 EXECUTE $source$
 WITH targets AS MATERIALIZED (
 SELECT * FROM unnest($2::uuid[],$3::timestamptz[]) b(device,bucket)
 ), source AS MATERIALIZED (
 SELECT e.device_id,b.bucket,e.source,e.tool,e.provider,e.correlation_id,e.conversation_id,e.id,e.occurred_at,e.kind,e.characters
 FROM public.shadow_events e JOIN targets b
 ON b.device=e.device_id AND e.occurred_at>=b.bucket AND e.occurred_at<b.bucket+interval '1 hour'
 WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[])
 AND e.occurred_at>=$4 AND e.occurred_at<$5 AND e.occurred_at>=$6 AND e.occurred_at<$7
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 ), correlation_values AS MATERIALIZED (
 SELECT e.device_id,e.bucket,e.source,e.tool,e.provider,e.correlation_id,min(e.conversation_id) AS conversation_id
 FROM source e WHERE e.correlation_id<>'' AND e.conversation_id<>''
 GROUP BY e.device_id,e.bucket,e.source,e.tool,e.provider,e.correlation_id
 ), start_values AS MATERIALIZED (
 SELECT e.device_id,e.bucket,e.source,e.tool,e.provider,
 CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
  WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END AS initial_key,
 min(e.occurred_at) AS first_at,bool_or(e.kind IN ('prompt','response')) AS has_messages
 FROM source e WHERE e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
 GROUP BY e.device_id,e.bucket,e.source,e.tool,e.provider,6
 ), route_values AS MATERIALIZED (
 SELECT e.device_id,e.bucket,e.source,e.tool,e.provider,e.conversation_id,
 min(e.occurred_at) AS first_at,max(e.occurred_at) AS last_at,bool_or(e.kind IN ('prompt','response')) AS has_messages
 FROM source e WHERE e.conversation_id<>'' AND NOT(e.kind='prompt' AND e.characters=0 AND e.correlation_id<>'') AND octet_length(e.tool)<=800 AND octet_length(e.provider)<=800 AND octet_length(e.conversation_id)<=800 AND octet_length(e.tool)+octet_length(e.provider)+octet_length(e.conversation_id)<=1600
 GROUP BY e.device_id,e.bucket,e.source,e.tool,e.provider,e.conversation_id
 ), route_hour_values AS MATERIALIZED (
 SELECT b.device,b.bucket,min(e.occurred_at) AS first_at,max(e.occurred_at) AS last_at,
 coalesce(bool_or(NOT(e.conversation_id<>'' AND NOT(e.kind='prompt' AND e.characters=0 AND e.correlation_id<>'') AND octet_length(e.tool)<=800 AND octet_length(e.provider)<=800 AND octet_length(e.conversation_id)<=800 AND octet_length(e.tool)+octet_length(e.provider)+octet_length(e.conversation_id)<=1600)),false) OR (count(e.id)>0 AND NOT(SELECT coalesce(bool_and(c.collisdeterministic),false)
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_collation c ON c.oid=a.attcollation
 WHERE a.attrelid='public.shadow_events'::regclass AND a.attname IN ('source','tool','provider','conversation_id','correlation_id'))) AS unsafe
 FROM targets b LEFT JOIN source e ON e.device_id=b.device AND e.bucket=b.bucket
 GROUP BY b.device,b.bucket
 ), old_routes AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.conversation_id,c.first_at,c.last_at,c.has_messages
 FROM public.readmodel_conversation_routes c JOIN targets b ON b.device=c.device_id AND b.bucket=c.bucket_start
 WHERE c.organization_id=$1 AND c.device_id=ANY($2::uuid[])
 ), route_changes AS MATERIALIZED (
 SELECT coalesce(v.device_id,c.device_id) AS device_id,coalesce(v.bucket,c.bucket) AS bucket,
 coalesce(v.source,c.source) AS source,coalesce(v.tool,c.tool) AS tool,coalesce(v.provider,c.provider) AS provider,
 coalesce(v.conversation_id,c.conversation_id) AS conversation_id,v.first_at,v.last_at,v.has_messages
 FROM route_values v FULL JOIN old_routes c ON
 (c.device_id,c.bucket,c.source,c.tool,c.provider,c.conversation_id)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.conversation_id)
 WHERE CASE WHEN v.device_id IS NULL THEN true WHEN c.device_id IS NULL THEN true
 ELSE (c.first_at,c.last_at,c.has_messages) IS DISTINCT FROM (v.first_at,v.last_at,v.has_messages) END
 ), removed_routes AS (
 DELETE FROM public.readmodel_conversation_routes c USING route_changes v WHERE v.first_at IS NULL AND c.organization_id=$1
 AND (c.device_id,c.bucket_start,c.source,c.tool,c.provider,c.conversation_id)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.conversation_id)
 RETURNING 1
 ), routes AS (
 INSERT INTO public.readmodel_conversation_routes AS existing
 (organization_id,device_id,bucket_start,source,tool,provider,conversation_id,first_at,last_at,has_messages)
 SELECT $1,v.device_id,v.bucket,v.source,v.tool,v.provider,v.conversation_id,v.first_at,v.last_at,v.has_messages FROM route_changes v WHERE v.first_at IS NOT NULL
 ON CONFLICT(organization_id,device_id,bucket_start,source,tool,provider,conversation_id)
 DO UPDATE SET first_at=excluded.first_at,last_at=excluded.last_at,has_messages=excluded.has_messages
 WHERE (existing.first_at,existing.last_at,existing.has_messages) IS DISTINCT FROM (excluded.first_at,excluded.last_at,excluded.has_messages)
 RETURNING 1
 ), route_hours AS (
 INSERT INTO public.readmodel_conversation_route_hours AS existing(organization_id,device_id,bucket_start,first_at,last_at,unsafe)
 SELECT $1,v.device,v.bucket,v.first_at,v.last_at,v.unsafe FROM route_hour_values v
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET first_at=excluded.first_at,last_at=excluded.last_at,unsafe=excluded.unsafe
 WHERE (existing.first_at,existing.last_at,existing.unsafe) IS DISTINCT FROM (excluded.first_at,excluded.last_at,excluded.unsafe)
 RETURNING 1
 ), old_correlations AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.correlation_id,c.conversation_id
 FROM targets b CROSS JOIN LATERAL (
 SELECT c.* FROM public.readmodel_conversation_correlations c
 WHERE c.organization_id=$1 AND c.device_id=b.device AND c.bucket_start=b.bucket OFFSET 0) c
 ), old_starts AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.initial_key,c.first_at,c.has_messages
 FROM targets b CROSS JOIN LATERAL (
 SELECT c.* FROM public.readmodel_conversation_starts c
 WHERE c.organization_id=$1 AND c.device_id=b.device AND c.bucket_start=b.bucket OFFSET 0) c
 ), correlation_changes AS MATERIALIZED (
 SELECT coalesce(v.device_id,c.device_id) AS device_id,coalesce(v.bucket,c.bucket) AS bucket,
 coalesce(v.source,c.source) AS source,coalesce(v.tool,c.tool) AS tool,coalesce(v.provider,c.provider) AS provider,
 coalesce(v.correlation_id,c.correlation_id) AS correlation_id,v.conversation_id
 FROM correlation_values v FULL JOIN old_correlations c
 ON (c.device_id,c.bucket,c.source,c.tool,c.provider,c.correlation_id)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.correlation_id)
 WHERE CASE WHEN v.device_id IS NULL THEN true WHEN c.device_id IS NULL THEN true
 ELSE c.conversation_id IS DISTINCT FROM v.conversation_id END
 ), start_changes AS MATERIALIZED (
 SELECT coalesce(v.device_id,c.device_id) AS device_id,coalesce(v.bucket,c.bucket) AS bucket,
 coalesce(v.source,c.source) AS source,coalesce(v.tool,c.tool) AS tool,coalesce(v.provider,c.provider) AS provider,
 coalesce(v.initial_key,c.initial_key) AS initial_key,v.first_at,v.has_messages
 FROM start_values v FULL JOIN old_starts c
 ON (c.device_id,c.bucket,c.source,c.tool,c.provider,c.initial_key)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.initial_key)
 WHERE CASE WHEN v.device_id IS NULL THEN true WHEN c.device_id IS NULL THEN true
 ELSE (c.first_at,c.has_messages) IS DISTINCT FROM (v.first_at,v.has_messages) END
 ), removed_correlations AS (
 DELETE FROM public.readmodel_conversation_correlations c USING correlation_changes v
 WHERE v.conversation_id IS NULL AND c.organization_id=$1
 AND (c.device_id,c.bucket_start,c.source,c.tool,c.provider,c.correlation_id)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.correlation_id)
 RETURNING 1
 ), removed_starts AS (
 DELETE FROM public.readmodel_conversation_starts c USING start_changes v
 WHERE v.first_at IS NULL AND c.organization_id=$1
 AND (c.device_id,c.bucket_start,c.source,c.tool,c.provider,c.initial_key)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.initial_key)
 RETURNING 1
 ), correlations AS (
 INSERT INTO public.readmodel_conversation_correlations AS existing
  (organization_id,device_id,bucket_start,source,tool,provider,correlation_id,conversation_id)
 SELECT $1,v.device_id,v.bucket,v.source,v.tool,v.provider,v.correlation_id,v.conversation_id FROM correlation_changes v
 WHERE v.conversation_id IS NOT NULL
 ON CONFLICT(organization_id,device_id,bucket_start,source,tool,provider,correlation_id)
 DO UPDATE SET conversation_id=excluded.conversation_id WHERE existing.conversation_id IS DISTINCT FROM excluded.conversation_id
 RETURNING 1
 )
 INSERT INTO public.readmodel_conversation_starts AS existing
  (organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,v.device_id,v.bucket,v.source,v.tool,v.provider,v.initial_key,v.first_at,v.has_messages FROM start_changes v
 WHERE v.first_at IS NOT NULL
 ON CONFLICT(organization_id,device_id,bucket_start,source,tool,provider,initial_key)
 DO UPDATE SET first_at=excluded.first_at,has_messages=excluded.has_messages
 WHERE (existing.first_at,existing.has_messages) IS DISTINCT FROM (excluded.first_at,excluded.has_messages)
 $source$ USING tenant,device_keys,bucket_starts,source_day,source_end,first_bucket,last_bucket;
END $publish$;
REVOKE ALL ON FUNCTION public.rebuild_conversation_hours_retained_core(uuid,uuid[],timestamptz[]) FROM PUBLIC;

-- Private until worker coordination, v3 coverage and retirement are integrated.
-- Source and published-hour snapshots are consumed before any hourly DML.
CREATE OR REPLACE FUNCTION public.rebuild_conversation_globals(tenant uuid,device_keys uuid[],bucket_starts timestamptz[])
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $global$
DECLARE source_day timestamptz; source_end timestamptz; first_bucket timestamptz; last_bucket timestamptz;
 active_phase text; retiring_day timestamptz; row_state record; batch jsonb:='[]'::jsonb; candidate jsonb; item jsonb; devices uuid[];
 batch_wire_upper bigint:=0; item_wire_bytes integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF array_ndims(device_keys)<>1 OR array_ndims(bucket_starts)<>1
  OR array_lower(device_keys,1)<>1 OR array_lower(bucket_starts,1)<>1
  OR cardinality(device_keys) NOT BETWEEN 1 AND 64 OR cardinality(device_keys)<>cardinality(bucket_starts) THEN
  RAISE EXCEPTION 'invalid conversation publication batch' USING ERRCODE='22023';
 END IF;
 source_day:=date_trunc('day',bucket_starts[1],'UTC');
 source_end:=source_day+interval '24 hours';
 IF EXISTS(SELECT 1 FROM unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE b.device IS NULL OR b.bucket IS NULL OR NOT isfinite(b.bucket)
  OR b.bucket<>date_trunc('hour',b.bucket,'UTC') OR date_trunc('day',b.bucket,'UTC')<>source_day)
  OR (SELECT count(DISTINCT (b.device,b.bucket)) FROM unnest(device_keys,bucket_starts) b(device,bucket))<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'invalid conversation publication scope' USING ERRCODE='22023';
 END IF;

 SELECT array_agg(DISTINCT d ORDER BY d) INTO devices FROM unnest(device_keys) d;
 IF NOT public.conversation_global_locks_held(tenant,devices) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global publication coordination missing';
 END IF;
 SELECT e.phase,e.retiring_day INTO active_phase,retiring_day FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle');
 -- Residual hourly records of a dropped day must never resurrect its state.
 IF active_phase='committed' AND source_day=retiring_day THEN RETURN; END IF;
 SELECT min(b.bucket),max(b.bucket)+interval '1 hour' INTO first_bucket,last_bucket FROM unnest(bucket_starts) b(bucket);
 FOR row_state IN EXECUTE $states$
 WITH targets AS MATERIALIZED (
 SELECT * FROM unnest($2::uuid[],$3::timestamptz[]) b(device,bucket)
 ), source AS MATERIALIZED (
 SELECT e.device_id,b.bucket,e.source,e.tool,e.provider,e.correlation_id,e.conversation_id,e.id,e.occurred_at,e.kind
 FROM public.shadow_events e JOIN targets b
 ON b.device=e.device_id AND e.occurred_at>=b.bucket AND e.occurred_at<b.bucket+interval '1 hour'
 WHERE e.organization_id=$1 AND e.device_id=ANY($2::uuid[])
 AND e.occurred_at>=$4 AND e.occurred_at<$5 AND e.occurred_at>=$6 AND e.occurred_at<$7
 AND ((e.correlation_id<>'' AND e.conversation_id<>'')
  OR (e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
   AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')))
 ), correlation_values AS MATERIALIZED (
 SELECT e.device_id,e.bucket,e.source,e.tool,e.provider,e.correlation_id,min(e.conversation_id) AS conversation_id
 FROM source e WHERE e.correlation_id<>'' AND e.conversation_id<>''
 GROUP BY e.device_id,e.bucket,e.source,e.tool,e.provider,e.correlation_id
 ), start_values AS MATERIALIZED (
 SELECT e.device_id,e.bucket,e.source,e.tool,e.provider,
 CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
  WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END AS initial_key,
 min(e.occurred_at) AS first_at,bool_or(e.kind IN ('prompt','response')) AS has_messages
 FROM source e WHERE e.source='browser' AND e.provider IN ('chatgpt.com','chat.openai.com')
 GROUP BY e.device_id,e.bucket,e.source,e.tool,e.provider,6
 ), old_correlations AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.correlation_id,c.conversation_id
 FROM targets b CROSS JOIN LATERAL (
 SELECT c.* FROM public.readmodel_conversation_correlations c
 WHERE c.organization_id=$1 AND c.device_id=b.device AND c.bucket_start=b.bucket OFFSET 0) c
 ), old_starts AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.initial_key,c.first_at,c.has_messages
 FROM targets b CROSS JOIN LATERAL (
 SELECT c.* FROM public.readmodel_conversation_starts c
 WHERE c.organization_id=$1 AND c.device_id=b.device AND c.bucket_start=b.bucket OFFSET 0) c
 ), correlation_changes AS MATERIALIZED (
 SELECT coalesce(v.device_id,c.device_id) AS device_id,coalesce(v.bucket,c.bucket) AS bucket,
 coalesce(v.source,c.source) AS source,coalesce(v.tool,c.tool) AS tool,coalesce(v.provider,c.provider) AS provider,
 coalesce(v.correlation_id,c.correlation_id) AS correlation_id,v.conversation_id
 FROM correlation_values v FULL JOIN old_correlations c
 ON (c.device_id,c.bucket,c.source,c.tool,c.provider,c.correlation_id)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.correlation_id)
 WHERE CASE WHEN v.device_id IS NULL THEN true WHEN c.device_id IS NULL THEN true
 ELSE c.conversation_id IS DISTINCT FROM v.conversation_id END
 ), start_changes AS MATERIALIZED (
 SELECT coalesce(v.device_id,c.device_id) AS device_id,coalesce(v.bucket,c.bucket) AS bucket,
 coalesce(v.source,c.source) AS source,coalesce(v.tool,c.tool) AS tool,coalesce(v.provider,c.provider) AS provider,
 coalesce(v.initial_key,c.initial_key) AS initial_key,v.first_at,v.has_messages
 FROM start_values v FULL JOIN old_starts c
 ON (c.device_id,c.bucket,c.source,c.tool,c.provider,c.initial_key)=(v.device_id,v.bucket,v.source,v.tool,v.provider,v.initial_key)
 WHERE CASE WHEN v.device_id IS NULL THEN true WHEN c.device_id IS NULL THEN true
 ELSE (c.first_at,c.has_messages) IS DISTINCT FROM (v.first_at,v.has_messages) END

 ), target_counts AS MATERIALIZED (
 SELECT device_id,source,tool,provider,initial_key,
 sum(old_heads)::bigint AS old_heads,sum(old_messages)::bigint AS old_messages,
 sum(new_heads)::bigint AS new_heads,sum(new_messages)::bigint AS new_messages,min(first_at) AS first_at
 FROM (
 SELECT device_id,source,tool,provider,initial_key,1 AS old_heads,has_messages::integer AS old_messages,0 AS new_heads,0 AS new_messages,NULL::timestamptz AS first_at FROM old_starts
 UNION ALL SELECT device_id,source,tool,provider,initial_key,0,0,1,has_messages::integer,first_at FROM start_values
 ) v GROUP BY device_id,source,tool,provider,initial_key
 ), target_correlations AS MATERIALIZED (
 SELECT device_id,source,tool,provider,'corr:'||correlation_id AS initial_key,min(conversation_id) AS conversation_id
 FROM correlation_values WHERE source='browser' AND provider IN ('chatgpt.com','chat.openai.com')
 GROUP BY device_id,source,tool,provider,correlation_id
 ), touched AS MATERIALIZED (
 SELECT device_id,source,tool,provider,initial_key,true AS start_key FROM target_counts
 UNION ALL SELECT device_id,source,tool,provider,'corr:'||correlation_id,false FROM old_correlations WHERE source='browser' AND provider IN ('chatgpt.com','chat.openai.com')
 UNION ALL SELECT device_id,source,tool,provider,initial_key,false FROM target_correlations
 ), touched_keys AS MATERIALIZED (
 SELECT device_id,source,tool,provider,initial_key,bool_or(start_key) AS start_key FROM touched GROUP BY device_id,source,tool,provider,initial_key
 ), raw_states AS MATERIALIZED (
 SELECT k.*,b.initial_key AS raw_key,b.staged_generation,b.head_count,b.message_head_count
 FROM touched_keys k
 LEFT JOIN LATERAL (SELECT b.initial_key,b.staged_generation,b.head_count,b.message_head_count FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=$1 AND b.device_id=k.device_id AND b.source=k.source AND b.tool=k.tool AND b.provider=k.provider AND b.initial_key=k.initial_key LIMIT 1) b ON true
 ), needed AS MATERIALIZED (
 SELECT device_id,source,tool,provider,initial_key FROM raw_states
 WHERE (raw_key IS NULL AND start_key) OR staged_generation IS NOT NULL
 OR ($8='preparing' AND (start_key OR raw_key IS NOT NULL))
 ), affected AS MATERIALIZED (
 SELECT device_id,source,tool,provider,initial_key FROM start_changes
 UNION SELECT device_id,source,tool,provider,'corr:'||correlation_id FROM correlation_changes WHERE source='browser' AND provider IN ('chatgpt.com','chat.openai.com')
 UNION SELECT device_id,source,tool,provider,initial_key FROM needed
 ), indexed_keys AS MATERIALIZED (
 -- Compute the identifier before the RLS-protected index lookup. Keeping
 -- substr in that lookup leaves it as a post-scan filter under the RLS barrier.
 SELECT k.*,CASE WHEN k.initial_key LIKE 'corr:%' THEN substr(k.initial_key,6) END AS correlation_id
 FROM affected k
 ), states AS (
 SELECT k.*,b.raw_key IS NOT NULL AS base_exists,b.staged_generation,
 CASE WHEN b.staged_generation IS NULL THEN b.head_count ELSE o.head_count END AS previous_old_heads,
 CASE WHEN b.staged_generation IS NULL THEN b.message_head_count ELSE o.message_head_count END AS previous_old_messages,
 CASE WHEN b.staged_generation IS NULL THEN b.head_count ELSE n.head_count END AS previous_new_heads,
 CASE WHEN b.staged_generation IS NULL THEN b.message_head_count ELSE n.message_head_count END AS previous_new_messages,
 coalesce(t.new_heads,0)-coalesce(t.old_heads,0) AS delta_heads,
 coalesce(t.new_messages,0)-coalesce(t.old_messages,0) AS delta_messages,
 coalesce(t.new_heads,0) AS target_heads,coalesce(t.new_messages,0) AS target_messages,
 t.first_at AS target_first,tc.conversation_id AS target_conversation,
 bootstrap.heads AS bootstrap_heads,bootstrap.messages AS bootstrap_messages,
 bootstrap.new_heads AS bootstrap_new_heads,bootstrap.new_messages AS bootstrap_new_messages,
 retiring.heads AS retiring_heads,retiring.messages AS retiring_messages,
 old_min.first_at AS old_first,
 CASE WHEN $8='idle' THEN old_min.first_at ELSE new_min.first_at END AS new_first,
 old_corr.conversation_id AS old_conversation,
 CASE WHEN $8='idle' THEN old_corr.conversation_id ELSE new_corr.conversation_id END AS new_conversation
 FROM indexed_keys k
 LEFT JOIN target_counts t USING(device_id,source,tool,provider,initial_key)
 LEFT JOIN target_correlations tc USING(device_id,source,tool,provider,initial_key)
 LEFT JOIN raw_states b USING(device_id,source,tool,provider,initial_key)
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o
 WHERE o.organization_id=$1 AND o.device_id=k.device_id AND o.source=k.source AND o.tool=k.tool AND o.provider=k.provider AND o.initial_key=k.initial_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n
 WHERE n.organization_id=$1 AND n.device_id=k.device_id AND n.source=k.source AND n.tool=k.tool AND n.provider=k.provider AND n.initial_key=k.initial_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 LEFT JOIN LATERAL (
 SELECT count(*)::bigint AS heads,count(*) FILTER(WHERE h.has_messages)::bigint AS messages,
 count(*) FILTER(WHERE $8='idle' OR h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours')::bigint AS new_heads,
 count(*) FILTER(WHERE h.has_messages AND ($8='idle' OR h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours'))::bigint AS new_messages
 FROM public.readmodel_conversation_starts h WHERE b.raw_key IS NULL AND h.organization_id=$1 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
 AND NOT EXISTS(SELECT 1 FROM targets x WHERE x.device=h.device_id AND x.bucket=h.bucket_start)
 ) bootstrap ON b.raw_key IS NULL
 LEFT JOIN LATERAL (
 -- One complete key has at most one head per UTC hour. The day therefore
 -- contains at most 24 members; ordered bounded lookup keeps the full-key/time
 -- index attractive even before fresh partitions have useful statistics.
 SELECT count(*)::bigint AS heads,count(*) FILTER(WHERE member.has_messages)::bigint AS messages
 FROM (
 SELECT h.has_messages FROM public.readmodel_conversation_starts h
 WHERE $8='preparing' AND b.raw_key IS NOT NULL AND b.staged_generation IS NULL
 AND h.organization_id=$1 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
 AND h.first_at>=$9 AND h.first_at<$9+interval '24 hours'
 ORDER BY h.first_at,h.bucket_start LIMIT 24
 ) member
 ) retiring ON $8='preparing' AND b.raw_key IS NOT NULL AND b.staged_generation IS NULL
 LEFT JOIN LATERAL (
 SELECT h.first_at FROM public.readmodel_conversation_starts h WHERE h.organization_id=$1 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
 AND NOT EXISTS(SELECT 1 FROM targets x WHERE x.device=h.device_id AND x.bucket=h.bucket_start) 
 ORDER BY h.first_at,h.bucket_start LIMIT 1) old_min ON true
 LEFT JOIN LATERAL (
 SELECT h.conversation_id FROM public.readmodel_conversation_correlations h
 WHERE k.initial_key LIKE 'corr:%' AND h.organization_id=$1
 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider
 AND h.correlation_id=k.correlation_id
 AND NOT EXISTS(SELECT 1 FROM targets x WHERE x.device=h.device_id AND x.bucket=h.bucket_start) 
 ORDER BY h.conversation_id,h.bucket_start LIMIT 1) old_corr ON true
 -- Idle epochs share the same bounds on both sides of publication.
 LEFT JOIN LATERAL (
 SELECT h.first_at FROM public.readmodel_conversation_starts h WHERE $8<>'idle' AND h.organization_id=$1 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider AND h.initial_key=k.initial_key
 AND NOT EXISTS(SELECT 1 FROM targets x WHERE x.device=h.device_id AND x.bucket=h.bucket_start) AND (h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours')
 ORDER BY h.first_at,h.bucket_start LIMIT 1) new_min ON true
 LEFT JOIN LATERAL (
 SELECT h.conversation_id FROM public.readmodel_conversation_correlations h
 WHERE $8<>'idle' AND k.initial_key LIKE 'corr:%' AND h.organization_id=$1
 AND h.device_id=k.device_id AND h.source=k.source AND h.tool=k.tool AND h.provider=k.provider
 AND h.correlation_id=k.correlation_id
 AND NOT EXISTS(SELECT 1 FROM targets x WHERE x.device=h.device_id AND x.bucket=h.bucket_start) AND (h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours')
 ORDER BY h.conversation_id,h.bucket_start LIMIT 1) new_corr ON true
 ), desired AS (
 SELECT s.*,
 CASE WHEN base_exists THEN previous_old_heads+delta_heads ELSE bootstrap_heads+target_heads END AS old_heads,
 CASE WHEN base_exists THEN previous_old_messages+delta_messages ELSE bootstrap_messages+target_messages END AS old_messages,
 CASE WHEN base_exists THEN previous_new_heads
 -CASE WHEN $8='preparing' AND staged_generation IS NULL THEN coalesce(retiring_heads,0) ELSE 0 END
 +CASE WHEN $8<>'idle' AND $4=$9 THEN 0 ELSE delta_heads END
 ELSE bootstrap_new_heads+CASE WHEN $8<>'idle' AND $4=$9 THEN 0 ELSE target_heads END END AS new_heads,
 CASE WHEN base_exists THEN previous_new_messages
 -CASE WHEN $8='preparing' AND staged_generation IS NULL THEN coalesce(retiring_messages,0) ELSE 0 END
 +CASE WHEN $8<>'idle' AND $4=$9 THEN 0 ELSE delta_messages END
 ELSE bootstrap_new_messages+CASE WHEN $8<>'idle' AND $4=$9 THEN 0 ELSE target_messages END END AS new_messages,
 least(old_first,target_first) AS old_minimum,
 least(new_first,CASE WHEN $8='idle' OR $4<>$9 THEN target_first END) AS new_minimum,
 CASE WHEN initial_key LIKE 'corr:%' THEN coalesce('conv:'||least(old_conversation,target_conversation),initial_key) ELSE initial_key END AS old_normalized,
 CASE WHEN initial_key LIKE 'corr:%' THEN coalesce('conv:'||least(new_conversation,CASE WHEN $8='idle' OR $4<>$9 THEN target_conversation END),initial_key) ELSE initial_key END AS new_normalized
 FROM states s
 )
 SELECT jsonb_build_object('device_id',device_id,'source',source,'tool',tool,'provider',provider,'initial_key',initial_key,
 'old_head_count',CASE WHEN $8='committed' THEN new_heads ELSE old_heads END,
 'old_message_head_count',CASE WHEN $8='committed' THEN new_messages ELSE old_messages END,
 'old_first_at',CASE WHEN $8='committed' THEN CASE WHEN new_heads>0 THEN new_minimum END ELSE CASE WHEN old_heads>0 THEN old_minimum END END,
 'old_normalized_key',CASE WHEN $8='committed' THEN CASE WHEN new_heads>0 THEN new_normalized END ELSE CASE WHEN old_heads>0 THEN old_normalized END END,
 'new_head_count',new_heads,'new_message_head_count',new_messages,
 'new_first_at',CASE WHEN new_heads>0 THEN new_minimum END,
 'new_normalized_key',CASE WHEN new_heads>0 THEN new_normalized END) AS value
 FROM desired ORDER BY device_id,source,tool,provider,initial_key
 $states$ USING tenant,device_keys,bucket_starts,source_day,source_end,first_bucket,last_bucket,active_phase,retiring_day LOOP
  item:=jsonb_build_array(row_state.value);
  item_wire_bytes:=octet_length(jsonb_send(item));
  candidate:=batch||item;
  -- The sum of the singleton encodings bounds the combined array from above.
  IF jsonb_array_length(candidate)>64 OR pg_column_size(candidate)>1048576
   OR (CASE WHEN batch_wire_upper+item_wire_bytes>1048576
       THEN octet_length(jsonb_send(candidate))>1048576 ELSE false END) THEN
   IF jsonb_array_length(batch)=0 THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='global publication record exceeds bound';
   END IF;
   PERFORM public.apply_conversation_global_states_core(tenant,batch);
   batch:=item;
   batch_wire_upper:=item_wire_bytes;
  ELSE batch:=candidate;
   batch_wire_upper:=batch_wire_upper+item_wire_bytes;
  END IF;
 END LOOP;
 IF jsonb_array_length(batch)>0 THEN PERFORM public.apply_conversation_global_states_core(tenant,batch); END IF;
 -- This retained-source variant intentionally has no age-based shortcut: only
 -- actual atomic partition retirement may remove a still-retained day.
 PERFORM public.rebuild_conversation_hours_retained_core(tenant,device_keys,bucket_starts);
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation source publication failed';
END $global$;
REVOKE ALL ON FUNCTION public.rebuild_conversation_globals(uuid,uuid[],timestamptz[]) FROM PUBLIC;
