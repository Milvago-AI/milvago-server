-- Literal scalar UTC-day/hour bounds keep each source plan on its requested
-- leaf. Only metadata needed for grouping leaves this owner-only primitive.
CREATE OR REPLACE FUNCTION public.conversation_global_hour_headers(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,buckets timestamptz[])
RETURNS TABLE(id uuid,occurred_at timestamptz,kind text,correlation_id text,conversation_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 1000
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $headers$
DECLARE source_day timestamptz; first_at timestamptz; until_at timestamptz;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[]::text[]);
 IF cardinality(buckets) NOT BETWEEN 1 AND 24 OR array_ndims(buckets)<>1 OR array_lower(buckets,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(buckets) b(value) WHERE b.value IS NULL OR NOT isfinite(b.value) OR b.value<>date_trunc('hour',b.value,'UTC')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation source hour batch';
 END IF;
 source_day:=date_trunc('day',buckets[1],'UTC');
 IF EXISTS(SELECT 1 FROM unnest(buckets) b(value) WHERE date_trunc('day',b.value,'UTC')<>source_day)
 OR (SELECT count(DISTINCT b.value) FROM unnest(buckets) b(value))<>cardinality(buckets) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation source day';
 END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation' AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation source read requires its statement pin';
 END IF;
 SELECT min(b.value),max(b.value)+interval '1 hour' INTO first_at,until_at FROM unnest(buckets) b(value);
 RETURN QUERY EXECUTE $source$
 SELECT e.id,e.occurred_at,e.kind,e.correlation_id,e.conversation_id FROM public.shadow_events e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND e.occurred_at>=$6 AND e.occurred_at<$7 AND e.occurred_at>=$8 AND e.occurred_at<$9
 AND date_trunc('hour',e.occurred_at,'UTC')=ANY($10::timestamptz[])
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 ORDER BY e.occurred_at,e.id
 $source$ USING tenant,device_key,source_name,tool_name,provider_name,source_day,source_day+interval '24 hours',first_at,until_at,buckets;
END $headers$;
REVOKE ALL ON FUNCTION public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[]) FROM PUBLIC;

-- Return complete replacement states, never additive rows. Old and current
-- source keys plus correlation aliases cover deletions and mappings whose own
-- opening lies outside the dirty hours. No stored model or queue row is changed.
CREATE OR REPLACE FUNCTION public.conversation_global_raw_overlay(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text)
RETURNS TABLE(initial_key text,previous_normalized_key text,previous_first_at timestamptz,previous_head_count bigint,previous_message_head_count bigint,
 normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $overlay$
DECLARE hours timestamptz[]; active_generation bigint; active_phase text; retired_day timestamptz;
 item record; emitted integer:=0; emitted_bytes bigint:=0;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[]::text[]);
 hours:=public.conversation_global_dirty_hours(tenant,device_key);
 IF cardinality(hours)=0 THEN RETURN; END IF;
 SELECT e.generation,e.phase,e.retiring_day INTO active_generation,active_phase,retired_day
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle');
 FOR item IN EXECUTE $states$
 WITH targets AS MATERIALIZED (SELECT b.value AS bucket FROM unnest($6::timestamptz[]) b(value)),
 days AS MATERIALIZED (SELECT array_agg(t.bucket ORDER BY t.bucket) AS buckets FROM targets t GROUP BY date_trunc('day',t.bucket,'UTC')),
 source AS MATERIALIZED (
 SELECT date_trunc('hour',e.occurred_at,'UTC') AS bucket,e.* FROM days d
 CROSS JOIN LATERAL public.conversation_global_hour_headers($1,$2,$3,$4,$5,d.buckets) e
 ), current_starts AS MATERIALIZED (
 SELECT e.bucket,CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id
 WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END AS initial_key,
 min(e.occurred_at) AS first_at,bool_or(e.kind IN ('prompt','response')) AS has_messages
 FROM source e GROUP BY e.bucket,2
 ), old_starts AS MATERIALIZED (
 SELECT h.initial_key,h.first_at,h.has_messages FROM targets t CROSS JOIN LATERAL (
 SELECT h.initial_key,h.first_at,h.has_messages FROM public.readmodel_conversation_starts h
 WHERE h.organization_id=$1 AND h.device_id=$2 AND h.bucket_start=t.bucket AND h.source=$3 AND h.tool=$4 AND h.provider=$5 OFFSET 0) h
 ), old_links AS MATERIALIZED (
 SELECT h.correlation_id FROM targets t CROSS JOIN LATERAL (
 SELECT h.correlation_id FROM public.readmodel_conversation_correlations h
 WHERE h.organization_id=$1 AND h.device_id=$2 AND h.bucket_start=t.bucket AND h.source=$3 AND h.tool=$4 AND h.provider=$5 OFFSET 0) h
 ), current_links AS MATERIALIZED (
 SELECT e.correlation_id,min(e.conversation_id) AS conversation_id FROM source e
 WHERE e.correlation_id<>'' AND e.conversation_id<>'' GROUP BY e.correlation_id
 ), target_counts AS MATERIALIZED (
 SELECT v.initial_key,sum(v.old_heads)::bigint AS old_heads,sum(v.old_messages)::bigint AS old_messages,
 sum(v.new_heads)::bigint AS new_heads,sum(v.new_messages)::bigint AS new_messages,min(v.first_at) AS first_at FROM (
 SELECT h.initial_key,1 AS old_heads,h.has_messages::integer AS old_messages,0 AS new_heads,0 AS new_messages,NULL::timestamptz AS first_at FROM old_starts h
 UNION ALL SELECT h.initial_key,0,0,1,h.has_messages::integer,h.first_at FROM current_starts h
 ) v GROUP BY v.initial_key
 ), affected AS MATERIALIZED (
 SELECT c.initial_key FROM target_counts c UNION SELECT 'corr:'||c.correlation_id FROM old_links c
 UNION SELECT 'corr:'||c.correlation_id FROM current_links c
 ), base_states AS MATERIALIZED (
 SELECT k.initial_key,b.initial_key IS NOT NULL AS base_exists,
 CASE WHEN b.staged_generation IS NULL THEN b.normalized_key WHEN $8='committed' THEN n.normalized_key ELSE o.normalized_key END AS normalized_key,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at WHEN $8='committed' THEN n.first_at ELSE o.first_at END AS first_at,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.head_count WHEN $8='committed' THEN n.head_count ELSE o.head_count END,0) AS heads,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.message_head_count WHEN $8='committed' THEN n.message_head_count ELSE o.message_head_count END,0) AS messages,
 b.staged_generation IS NOT NULL AND (b.staged_generation IS DISTINCT FROM $7 OR $8 NOT IN ('preparing','committed') OR o.initial_key IS NULL OR n.initial_key IS NULL) AS invalid_prior
 FROM affected k
 LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5 AND b.initial_key=k.initial_key LIMIT 1) b ON true
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=$1 AND o.device_id=$2 AND o.source=$3 AND o.tool=$4 AND o.provider=$5 AND o.initial_key=k.initial_key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=$1 AND n.device_id=$2 AND n.source=$3 AND n.tool=$4 AND n.provider=$5 AND n.initial_key=k.initial_key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 ), states AS (
 SELECT b.*,coalesce(t.old_heads,0) AS old_heads,coalesce(t.old_messages,0) AS old_messages,
 b.heads-coalesce(t.old_heads,0)+coalesce(t.new_heads,0) AS new_heads,
 b.messages-coalesce(t.old_messages,0)+coalesce(t.new_messages,0) AS new_messages,
 m.first_at AS clean_first,t.first_at AS current_first,
 least(CASE WHEN NOT(date_trunc('hour',b.first_at,'UTC')=ANY($6::timestamptz[])) THEN b.first_at ELSE m.first_at END,t.first_at) AS desired_first,
 CASE WHEN b.initial_key LIKE 'corr:%' THEN coalesce('conv:'||least(c.conversation_id,v.conversation_id),b.initial_key) ELSE b.initial_key END AS desired_normalized
 FROM base_states b LEFT JOIN target_counts t USING(initial_key)
 LEFT JOIN current_links v ON b.initial_key='corr:'||v.correlation_id
 LEFT JOIN LATERAL (SELECT h.first_at FROM public.readmodel_conversation_starts h
 WHERE (NOT b.base_exists OR b.first_at IS NULL OR date_trunc('hour',b.first_at,'UTC')=ANY($6::timestamptz[]))
 AND h.organization_id=$1 AND h.device_id=$2
 -- Keep the equality prefix separate from the remaining lexicographic range.
 -- Finite first_at makes these bounds exactly one source/tool/provider/key.
 -- Repeating that prefix inside the row range prevents efficient positioning;
 -- separate equalities on all remaining columns can favor a scope/hour scan.
 AND (h.source,h.tool,h.provider,h.initial_key,h.first_at)
 >=($3,$4,$5,b.initial_key,'-infinity'::timestamptz)
 AND (h.source,h.tool,h.provider,h.initial_key,h.first_at)
 <($3,$4,$5,b.initial_key,'infinity'::timestamptz)
 AND NOT(h.bucket_start=ANY($6::timestamptz[])) AND ($8<>'committed' OR h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours')
 ORDER BY h.source,h.tool,h.provider,h.initial_key,h.first_at,h.bucket_start LIMIT 1) m ON true
 LEFT JOIN LATERAL (SELECT h.conversation_id FROM public.readmodel_conversation_correlations h
 WHERE b.initial_key LIKE 'corr:%' AND h.organization_id=$1 AND h.device_id=$2 AND h.source=$3 AND h.tool=$4 AND h.provider=$5 AND h.correlation_id=substr(b.initial_key,6)
 AND NOT(h.bucket_start=ANY($6::timestamptz[])) AND ($8<>'committed' OR h.bucket_start<$9 OR h.bucket_start>=$9+interval '24 hours')
 ORDER BY h.conversation_id,h.bucket_start LIMIT 1) c ON true
 )
 SELECT s.initial_key,s.normalized_key AS previous_normalized_key,s.first_at AS previous_first_at,s.heads AS previous_head_count,s.messages AS previous_message_head_count,
 CASE WHEN s.new_heads>0 THEN s.desired_normalized END AS normalized_key,
 CASE WHEN s.new_heads>0 THEN s.desired_first END AS first_at,s.new_heads AS head_count,s.new_messages AS message_head_count,
 s.invalid_prior OR s.heads<s.old_heads OR s.messages<s.old_messages
 OR (NOT s.base_exists AND (s.old_heads>0 OR s.clean_first IS NOT NULL))
 OR s.new_heads<0 OR s.new_messages<0 OR s.new_messages>s.new_heads
 OR (s.new_heads>0 AND (s.desired_first IS NULL OR NOT isfinite(s.desired_first)))
 OR (s.new_heads=0 AND s.desired_first IS NOT NULL) AS invalid_state
 FROM states s ORDER BY s.initial_key
 $states$ USING tenant,device_key,source_name,tool_name,provider_name,hours,active_generation,active_phase,retired_day LOOP
  IF item.invalid_state THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation raw overlay has inconsistent coverage or state'; END IF;
  IF (item.previous_normalized_key,item.previous_first_at,item.previous_head_count,item.previous_message_head_count)
   IS NOT DISTINCT FROM (item.normalized_key,item.first_at,item.head_count,item.message_head_count) THEN CONTINUE; END IF;
  emitted:=emitted+1;
  emitted_bytes:=emitted_bytes+octet_length(jsonb_send(to_jsonb(item)));
  IF emitted>4096 OR emitted_bytes>8388608 OR octet_length(item.initial_key)>4096 OR octet_length(item.normalized_key)>4096 OR octet_length(item.previous_normalized_key)>4096 THEN
   RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation raw overlay exceeds its replacement bound';
  END IF;
  initial_key:=item.initial_key; previous_normalized_key:=item.previous_normalized_key; previous_first_at:=item.previous_first_at;
  previous_head_count:=item.previous_head_count; previous_message_head_count:=item.previous_message_head_count;
  normalized_key:=item.normalized_key; first_at:=item.first_at; head_count:=item.head_count; message_head_count:=item.message_head_count;
  RETURN NEXT;
 END LOOP;
END $overlay$;
REVOKE ALL ON FUNCTION public.conversation_global_raw_overlay(uuid,uuid,text,text,text) FROM PUBLIC;

-- Materialize the raw replacement exactly once. Canonical counts are counts
-- of raw members, not event/hour totals. Both arrays share one source snapshot.
CREATE OR REPLACE FUNCTION public.conversation_global_overlay_frame(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text)
RETURNS TABLE(raw_states jsonb,canonical_states jsonb)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 1
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $frame$
DECLARE raw_frame jsonb; canonical_frame jsonb; invalid boolean; replacements bigint;
 active_generation bigint; active_phase text; chosen_side smallint;
BEGIN
 SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.initial_key),'[]'::jsonb) INTO raw_frame
 FROM public.conversation_global_raw_overlay(tenant,device_key,source_name,tool_name,provider_name) r;
 IF jsonb_array_length(raw_frame)=0 THEN RETURN QUERY SELECT raw_frame,'[]'::jsonb; RETURN; END IF;
 SELECT e.generation,e.phase INTO active_generation,active_phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle');
 chosen_side:=CASE WHEN active_phase='committed' THEN 1 ELSE 0 END;
 EXECUTE $canonical$
 WITH raw AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($6::jsonb) r(initial_key text,previous_normalized_key text,previous_first_at timestamptz,previous_head_count bigint,previous_message_head_count bigint,
 normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
 ), contributions AS MATERIALIZED (
 SELECT v.key,sum(v.old_members)::bigint AS old_members,sum(v.old_messages)::bigint AS old_messages,
 sum(v.new_members)::bigint AS new_members,sum(v.new_messages)::bigint AS new_messages,min(v.first_at) AS new_first FROM (
 SELECT r.previous_normalized_key AS key,1 AS old_members,(r.previous_message_head_count>0)::integer AS old_messages,0 AS new_members,0 AS new_messages,NULL::timestamptz AS first_at FROM raw r WHERE r.previous_head_count>0
 UNION ALL SELECT r.normalized_key,0,0,1,(r.message_head_count>0)::integer,r.first_at FROM raw r WHERE r.head_count>0
 ) v GROUP BY v.key
 ), base_states AS MATERIALIZED (
 SELECT k.*,b.initial_key IS NOT NULL AS base_exists,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at WHEN $8='committed' THEN n.first_at ELSE o.first_at END AS first_at,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.raw_count WHEN $8='committed' THEN n.raw_count ELSE o.raw_count END,0) AS members,
 coalesce(CASE WHEN b.staged_generation IS NULL THEN b.message_raw_count WHEN $8='committed' THEN n.message_raw_count ELSE o.message_raw_count END,0) AS messages,
 b.staged_generation IS NOT NULL AND (b.staged_generation IS DISTINCT FROM $7 OR $8 NOT IN ('preparing','committed') OR o.initial_key IS NULL OR n.initial_key IS NULL) AS invalid_prior
 FROM contributions k
 LEFT JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5 AND b.initial_key=k.key LIMIT 1) b ON true
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_global_stage o WHERE o.organization_id=$1 AND o.device_id=$2 AND o.source=$3 AND o.tool=$4 AND o.provider=$5 AND o.initial_key=k.key AND o.generation=b.staged_generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_global_stage n WHERE n.organization_id=$1 AND n.device_id=$2 AND n.source=$3 AND n.tool=$4 AND n.provider=$5 AND n.initial_key=k.key AND n.generation=b.staged_generation AND n.side=1 LIMIT 1) n ON true
 ), states AS (
 SELECT b.*,b.members-b.old_members+b.new_members AS desired_members,b.messages-b.old_messages+b.new_messages AS desired_messages,
 least(m.first_at,b.new_first) AS desired_first,
 m.generation IS NULL OR (a.staged_generation=m.generation AND o.initial_key IS NOT NULL AND n.initial_key IS NOT NULL) AS minimum_valid
 FROM base_states b
 LEFT JOIN LATERAL (
 SELECT c.initial_key,c.first_at,c.generation FROM (
 (SELECT r.initial_key,r.first_at,NULL::bigint AS generation FROM public.readmodel_conversation_raw r
 WHERE r.organization_id=$1 AND r.device_id=$2 AND r.source=$3 AND r.tool=$4 AND r.provider=$5
 AND r.normalized_key=b.key AND r.staged_generation IS NULL AND r.head_count>0 AND r.initial_key NOT IN (SELECT changed.initial_key FROM raw changed)
 ORDER BY r.first_at,r.initial_key LIMIT 1)
 UNION ALL
 (SELECT s.initial_key,s.first_at,s.generation FROM public.readmodel_conversation_raw_stage s
 WHERE $8 IN ('preparing','committed') AND s.organization_id=$1 AND s.device_id=$2 AND s.source=$3 AND s.tool=$4 AND s.provider=$5
 AND s.generation=$7 AND s.side=$9 AND s.normalized_key=b.key AND s.head_count>0 AND s.initial_key NOT IN (SELECT changed.initial_key FROM raw changed)
 ORDER BY s.first_at,s.initial_key LIMIT 1)
 ) c ORDER BY c.first_at,c.initial_key LIMIT 1
 ) m ON true
 LEFT JOIN LATERAL (SELECT a.staged_generation FROM public.readmodel_conversation_raw a WHERE a.organization_id=$1 AND a.device_id=$2 AND a.source=$3 AND a.tool=$4 AND a.provider=$5 AND a.initial_key=m.initial_key LIMIT 1) a ON true
 LEFT JOIN LATERAL (SELECT o.initial_key FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=$1 AND o.device_id=$2 AND o.source=$3 AND o.tool=$4 AND o.provider=$5 AND o.initial_key=m.initial_key AND o.generation=m.generation AND o.side=0 LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.initial_key FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=$1 AND n.device_id=$2 AND n.source=$3 AND n.tool=$4 AND n.provider=$5 AND n.initial_key=m.initial_key AND n.generation=m.generation AND n.side=1 LIMIT 1) n ON true
 ), desired AS (
 SELECT s.key AS initial_key,s.first_at AS previous_first_at,s.members AS previous_raw_count,s.messages AS previous_message_raw_count,
 CASE WHEN s.desired_members>0 THEN s.desired_first END AS first_at,s.desired_members AS raw_count,s.desired_messages AS message_raw_count,
 s.invalid_prior OR s.minimum_valid IS NOT TRUE OR s.members<s.old_members OR s.messages<s.old_messages
 OR (NOT s.base_exists AND s.old_members>0) OR s.desired_members<0 OR s.desired_messages<0 OR s.desired_messages>s.desired_members
 OR (s.desired_members>0 AND (s.desired_first IS NULL OR NOT isfinite(s.desired_first)))
 OR (s.desired_members=0 AND s.desired_first IS NOT NULL) AS invalid_state FROM states s
 ), changed AS (
 SELECT d.* FROM desired d WHERE d.invalid_state OR (d.previous_first_at,d.previous_raw_count,d.previous_message_raw_count)
 IS DISTINCT FROM (d.first_at,d.raw_count,d.message_raw_count)
 ) SELECT coalesce(jsonb_agg(to_jsonb(c)-'invalid_state' ORDER BY c.initial_key),'[]'::jsonb),coalesce(bool_or(c.invalid_state),false),count(*) FROM changed c
 $canonical$ INTO canonical_frame,invalid,replacements
 USING tenant,device_key,source_name,tool_name,provider_name,raw_frame,active_generation,active_phase,chosen_side;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation canonical overlay has inconsistent coverage or state'; END IF;
 IF replacements>8192 OR pg_column_size(raw_frame)>8388608 OR octet_length(jsonb_send(raw_frame))>8388608
 OR pg_column_size(canonical_frame)>8388608 OR octet_length(jsonb_send(canonical_frame))>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation canonical overlay exceeds its replacement bound';
 END IF;
 RETURN QUERY SELECT raw_frame,canonical_frame;
END $frame$;
REVOKE ALL ON FUNCTION public.conversation_global_overlay_frame(uuid,uuid,text,text,text) FROM PUBLIC;

-- One complete frame serves the whole request batch within this statement's
-- snapshot. Changed keys must be excluded even when their replacement has no
-- messages, has disappeared, or moved to the other side of the boundary.
CREATE OR REPLACE FUNCTION public.validate_conversation_global_neighbor_requests(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,requests jsonb)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $validate_neighbors$
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[]::text[]);
 IF jsonb_typeof(requests)<>'array' OR octet_length(jsonb_send(requests))>1048576 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation neighbor batch';
 END IF;
 IF jsonb_array_length(requests) NOT BETWEEN 1 AND 256 OR EXISTS(
 SELECT 1 FROM jsonb_array_elements(requests) r(value)
 WHERE jsonb_typeof(r.value)<>'object' OR jsonb_typeof(r.value->'at') IS DISTINCT FROM 'string'
 OR jsonb_typeof(r.value->'key') IS DISTINCT FROM 'string' OR jsonb_typeof(r.value->'direction') IS DISTINCT FROM 'number'
 OR r.value->'direction' NOT IN ('-1'::jsonb,'1'::jsonb)
 OR (r.value-ARRAY['at','key','direction'])<>'{}'::jsonb) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation neighbor boundaries';
 END IF;
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY(SELECT r.value->>'key' FROM jsonb_array_elements(requests) r(value)));
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(requests) r(value) WHERE NOT isfinite((r.value->>'at')::timestamptz)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation neighbor time';
 END IF;
END $validate_neighbors$;
REVOKE ALL ON FUNCTION public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb) FROM PUBLIC;

-- This owner-only core accepts a frame constructed in the same SQL statement.
-- Its argument is never a caller-supplied API payload or a cross-request cache.
CREATE OR REPLACE FUNCTION public.conversation_global_frame_neighbors(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,requests jsonb,canonical_frame jsonb)
RETURNS TABLE(request_index integer,initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $neighbors$
DECLARE excluded_keys text[]; request record; point record; visible record;
 active_generation bigint; active_phase text; chosen_side smallint;
 direction integer; comparison text; ordering text; stream integer; selected_stream integer;
 cached_keys text[]; cached_times timestamptz[]; cached_counts bigint[]; cached_messages bigint[]; loaded boolean[]; validated boolean[];
 overlay_points jsonb; overlay_position integer; overlay_length integer; query text;
BEGIN
 PERFORM public.validate_conversation_global_neighbor_requests(tenant,device_key,source_name,tool_name,provider_name,requests);
 IF jsonb_typeof(canonical_frame)<>'array' OR octet_length(jsonb_send(canonical_frame))>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation frame';
 END IF;
 IF jsonb_array_length(canonical_frame)>8192 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation frame count'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation' AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='private global conversation frame requires its statement pin';
 END IF;
 SELECT coalesce(array_agg(r.value->>'initial_key'),ARRAY[]::text[]) INTO excluded_keys FROM jsonb_array_elements(canonical_frame) r(value);
 SELECT e.generation,e.phase INTO active_generation,active_phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 active_phase:=coalesce(active_phase,'idle'); chosen_side:=CASE WHEN active_phase='committed' THEN 1 ELSE 0 END;
 FOR direction IN SELECT unnest(ARRAY[-1,1]) LOOP
  comparison:=CASE WHEN direction=1 THEN '>' ELSE '<' END; ordering:=CASE WHEN direction=1 THEN 'ASC' ELSE 'DESC' END;
  cached_keys:=ARRAY[NULL,NULL,NULL]::text[]; cached_times:=ARRAY[NULL,NULL,NULL]::timestamptz[];
  cached_counts:=ARRAY[0,0,0]::bigint[]; cached_messages:=ARRAY[0,0,0]::bigint[]; loaded:=ARRAY[false,false,false]; validated:=ARRAY[false,false,false];
  EXECUTE 'SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.first_at '||ordering||',r.initial_key '||ordering||'),''[]''::jsonb)
   FROM jsonb_to_recordset($1) r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint) WHERE r.message_raw_count>0'
  INTO overlay_points USING canonical_frame;
  overlay_position:=0; overlay_length:=jsonb_array_length(overlay_points);
  -- Boundaries and all three candidate streams advance in the same order.
  -- An exhausted stream remains exhausted; a future candidate can be reused.
  -- Thus excluded old points are not revisited for every following boundary.
  FOR request IN EXECUTE 'SELECT r.ordinality::integer AS request_index,(r.value->>''at'')::timestamptz AS at,r.value->>''key'' AS key
   FROM jsonb_array_elements($1) WITH ORDINALITY r(value,ordinality)
   WHERE CASE WHEN r.value->''direction''=''1''::jsonb THEN 1 ELSE -1 END=$2
   ORDER BY (r.value->>''at'')::timestamptz '||ordering||',r.value->>''key'' '||ordering
  USING requests,direction LOOP
   FOR stream IN 1..3 LOOP
    IF loaded[stream] AND (cached_keys[stream] IS NULL OR
     (direction=1 AND (cached_times[stream],cached_keys[stream])>(request.at,request.key)) OR
     (direction=-1 AND (cached_times[stream],cached_keys[stream])<(request.at,request.key))) THEN CONTINUE; END IF;
    loaded[stream]:=true; validated[stream]:=false;
    IF stream=3 THEN
     cached_keys[stream]:=NULL;
     WHILE overlay_position<overlay_length LOOP
      SELECT r.* INTO point FROM jsonb_to_record(overlay_points->overlay_position)
       r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint);
      overlay_position:=overlay_position+1;
      IF (direction=1 AND (point.first_at,point.initial_key)>(request.at,request.key)) OR
       (direction=-1 AND (point.first_at,point.initial_key)<(request.at,request.key)) THEN
       cached_keys[stream]:=point.initial_key; cached_times[stream]:=point.first_at;
       cached_counts[stream]:=point.raw_count; cached_messages[stream]:=point.message_raw_count; EXIT;
      END IF;
     END LOOP;
     CONTINUE;
    END IF;
    IF stream=1 THEN
     query:='SELECT b.initial_key,b.first_at,b.raw_count,b.message_raw_count FROM public.readmodel_conversation_global b
      WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5
      AND b.staged_generation IS NULL AND b.message_raw_count>0 AND NOT(b.initial_key=ANY($11::text[]))
      AND (b.first_at,b.initial_key)'||comparison||'($6::timestamptz,$7::text)
      ORDER BY b.first_at '||ordering||',b.initial_key '||ordering||' LIMIT 1';
    ELSE
     query:='SELECT s.initial_key,s.first_at,s.raw_count,s.message_raw_count FROM public.readmodel_conversation_global_stage s
      WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source=$3 AND s.tool=$4 AND s.provider=$5
      AND s.generation=$8 AND s.side=$9 AND $10::text IN (''preparing'',''committed'') AND s.message_raw_count>0 AND NOT(s.initial_key=ANY($11::text[]))
      AND (s.first_at,s.initial_key)'||comparison||'($6::timestamptz,$7::text)
      ORDER BY s.first_at '||ordering||',s.initial_key '||ordering||' LIMIT 1';
    END IF;
    EXECUTE query INTO point USING tenant,device_key,source_name,tool_name,provider_name,request.at,request.key,active_generation,chosen_side,active_phase,excluded_keys;
    cached_keys[stream]:=point.initial_key; cached_times[stream]:=point.first_at;
    cached_counts[stream]:=point.raw_count; cached_messages[stream]:=point.message_raw_count;
   END LOOP;
   selected_stream:=NULL;
   FOR stream IN 1..3 LOOP
    IF cached_keys[stream] IS NULL THEN CONTINUE; END IF;
    IF selected_stream IS NULL OR
     (direction=1 AND (cached_times[stream],cached_keys[stream])<(cached_times[selected_stream],cached_keys[selected_stream])) OR
     (direction=-1 AND (cached_times[stream],cached_keys[stream])>(cached_times[selected_stream],cached_keys[selected_stream])) THEN selected_stream:=stream; END IF;
   END LOOP;
   IF selected_stream IS NULL THEN CONTINUE; END IF;
   IF selected_stream<>3 AND NOT validated[selected_stream] THEN
    SELECT r.* INTO visible FROM public.conversation_global_canonical_rows(tenant,device_key,source_name,tool_name,provider_name,ARRAY[cached_keys[selected_stream]]) r;
    IF NOT FOUND OR (visible.first_at,visible.raw_count,visible.message_raw_count) IS DISTINCT FROM
     (cached_times[selected_stream],cached_counts[selected_stream],cached_messages[selected_stream]) THEN
     RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation neighbor representation is incomplete';
    END IF;
    validated[selected_stream]:=true;
   END IF;
   request_index:=request.request_index; initial_key:=cached_keys[selected_stream]; first_at:=cached_times[selected_stream];
   raw_count:=cached_counts[selected_stream]; message_raw_count:=cached_messages[selected_stream]; RETURN NEXT;
  END LOOP;
 END LOOP;
END $neighbors$;
REVOKE ALL ON FUNCTION public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_overlay_neighbors(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,requests jsonb)
RETURNS TABLE(request_index integer,initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $neighbor_frame$
DECLARE canonical_frame jsonb;
BEGIN
 PERFORM public.validate_conversation_global_neighbor_requests(tenant,device_key,source_name,tool_name,provider_name,requests);
 SELECT f.canonical_states INTO canonical_frame FROM public.conversation_global_overlay_frame(tenant,device_key,source_name,tool_name,provider_name) f;
 RETURN QUERY SELECT n.* FROM public.conversation_global_frame_neighbors(tenant,device_key,source_name,tool_name,provider_name,requests,canonical_frame) n;
END $neighbor_frame$;
REVOKE ALL ON FUNCTION public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb) FROM PUBLIC;

-- Forward grouping uses complete canonical points, including navigation-only
-- points which retain their own key. Recovery is one hop, never transitive.
CREATE OR REPLACE FUNCTION public.conversation_global_frame_keys(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,key_values text[],canonical_frame jsonb)
RETURNS TABLE(initial_key text,group_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $keys$
DECLARE states jsonb; next_keys jsonb:='[]'::jsonb; batch record; mapped jsonb;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,key_values);
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 IF jsonb_typeof(canonical_frame)<>'array' OR octet_length(jsonb_send(canonical_frame))>8388608 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation key frame';
 END IF;
 IF jsonb_array_length(canonical_frame)>8192 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid private global conversation key frame count'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation' AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='private global conversation key frame requires its statement pin';
 END IF;
 WITH replacement AS MATERIALIZED (
 SELECT r.* FROM jsonb_to_recordset(canonical_frame) r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 ), current AS (
 SELECT b.* FROM public.conversation_global_canonical_rows(tenant,device_key,source_name,tool_name,provider_name,key_values) b
 WHERE b.raw_count>0 AND NOT EXISTS(SELECT 1 FROM replacement r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT r.* FROM replacement r WHERE r.raw_count>0 AND r.initial_key=ANY(key_values)
 ) SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.initial_key),'[]'::jsonb) INTO states FROM current c;
 IF jsonb_array_length(states)>256 OR octet_length(jsonb_send(states))>2097152 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation key frame exceeds its bound';
 END IF;
 -- At most two batches leave room for timestamps and JSON syntax even when
 -- every opaque key uses its full byte allowance. Both reuse the same frame.
 FOR batch IN
 SELECT jsonb_agg(jsonb_build_object('at',s.first_at,'key',s.initial_key,'direction',1) ORDER BY s.n) AS requests
 FROM (SELECT r.*,row_number() OVER(ORDER BY r.initial_key) AS n
 FROM jsonb_to_recordset(states) r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 WHERE r.initial_key NOT LIKE 'conv:%' AND r.message_raw_count>0) s GROUP BY (s.n-1)/128 LOOP
  SELECT coalesce(jsonb_agg(jsonb_build_object('key',batch.requests->(n.request_index-1)->>'key','next_key',n.initial_key)),'[]'::jsonb) INTO mapped
  FROM public.conversation_global_frame_neighbors(tenant,device_key,source_name,tool_name,provider_name,batch.requests,canonical_frame) n;
  next_keys:=next_keys||mapped;
 END LOOP;
 RETURN QUERY SELECT s.initial_key,CASE WHEN n.next_key LIKE 'conv:%' THEN n.next_key ELSE s.initial_key END,s.first_at
 FROM jsonb_to_recordset(states) s(initial_key text,first_at timestamptz)
 LEFT JOIN jsonb_to_recordset(next_keys) n(key text,next_key text) ON n.key=s.initial_key;
END $keys$;
REVOKE ALL ON FUNCTION public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_overlay_keys(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,key_values text[])
RETURNS TABLE(initial_key text,group_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $forward_frame$
DECLARE canonical_frame jsonb;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,key_values);
 IF cardinality(key_values)=0 THEN RETURN; END IF;
 SELECT f.canonical_states INTO canonical_frame FROM public.conversation_global_overlay_frame(tenant,device_key,source_name,tool_name,provider_name) f;
 RETURN QUERY SELECT k.* FROM public.conversation_global_frame_keys(tenant,device_key,source_name,tool_name,provider_name,key_values,canonical_frame) k;
END $forward_frame$;
REVOKE ALL ON FUNCTION public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[]) FROM PUBLIC;
