-- Only minimum conversation identifiers are retained per correlation/hour.
-- Opaque keys stay private to PostgreSQL; the publisher receives no key rows.
CREATE OR REPLACE FUNCTION public.rebuild_conversation_correlations(tenant uuid,device_keys uuid[],bucket_starts timestamptz[])
RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto SET jit=off AS $publish$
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
 IF source_end<=statement_timestamp()-1095*interval '24 hours' THEN
  DELETE FROM public.readmodel_conversation_correlations c USING unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE c.organization_id=tenant AND c.device_id=b.device AND c.bucket_start=b.bucket;
  DELETE FROM public.readmodel_conversation_starts c USING unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE c.organization_id=tenant AND c.device_id=b.device AND c.bucket_start=b.bucket;
  DELETE FROM public.readmodel_conversation_routes c USING unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE c.organization_id=tenant AND c.device_id=b.device AND c.bucket_start=b.bucket;
  DELETE FROM public.readmodel_conversation_route_hours c USING unnest(device_keys,bucket_starts) b(device,bucket)
  WHERE c.organization_id=tenant AND c.device_id=b.device AND c.bucket_start=b.bucket;
  RETURN;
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
 FROM public.readmodel_conversation_correlations c JOIN targets b ON b.device=c.device_id AND b.bucket=c.bucket_start
 WHERE c.organization_id=$1 AND c.device_id=ANY($2::uuid[])
 ), old_starts AS MATERIALIZED (
 SELECT c.device_id,c.bucket_start AS bucket,c.source,c.tool,c.provider,c.initial_key,c.first_at,c.has_messages
 FROM public.readmodel_conversation_starts c JOIN targets b ON b.device=c.device_id AND b.bucket=c.bucket_start
 WHERE c.organization_id=$1 AND c.device_id=ANY($2::uuid[])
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
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private conversation correlation publication failed' USING ERRCODE=SQLSTATE;
END $publish$;
REVOKE ALL ON FUNCTION public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.certify_conversation_coverage(tenant uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto SET jit=off AS $certify$
DECLARE from_day timestamptz; to_day timestamptz;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation coverage organization scope mismatch' USING ERRCODE='42501';
 END IF;
 from_day:=date_trunc('day',statement_timestamp(),'UTC')-1095*interval '24 hours';
 to_day:=date_trunc('day',statement_timestamp(),'UTC')+interval '48 hours';
 IF EXISTS(SELECT 1 FROM generate_series(0,1096) n(i)
  WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills b WHERE b.organization_id=tenant
   AND b.model='conversation_corr_v1' AND b.day=((from_day+n.i*interval '24 hours') AT TIME ZONE 'UTC')::date
   AND b.completed AND b.enumeration='device_hours_routes_v1')) THEN
  RETURN false;
 END IF;
 -- A completed cursor and its enqueued hours commit atomically. Readers
 -- replace every still-dirty day from source until all its models publish.
 INSERT INTO public.readmodel_conversation_coverage(organization_id,covered_from,covered_to)
 VALUES(tenant,from_day,to_day) ON CONFLICT(organization_id) DO UPDATE
 SET covered_from=excluded.covered_from,covered_to=excluded.covered_to,certified_at=clock_timestamp()
 WHERE readmodel_conversation_coverage.covered_from IS DISTINCT FROM excluded.covered_from
 OR readmodel_conversation_coverage.covered_to IS DISTINCT FROM excluded.covered_to;
 INSERT INTO public.readmodel_chronology_coverage(organization_id,covered_from,covered_to)
 VALUES(tenant,from_day,to_day) ON CONFLICT(organization_id) DO UPDATE
 SET covered_from=excluded.covered_from,covered_to=excluded.covered_to
 WHERE readmodel_chronology_coverage.covered_from IS DISTINCT FROM excluded.covered_from
 OR readmodel_chronology_coverage.covered_to IS DISTINCT FROM excluded.covered_to;
 INSERT INTO public.readmodel_conversation_routes_coverage(organization_id,covered_from,covered_to)
 VALUES(tenant,from_day,to_day) ON CONFLICT(organization_id) DO UPDATE SET covered_from=excluded.covered_from,covered_to=excluded.covered_to
 WHERE (readmodel_conversation_routes_coverage.covered_from,readmodel_conversation_routes_coverage.covered_to)
 IS DISTINCT FROM (excluded.covered_from,excluded.covered_to);
 RETURN true;
END $certify$;
REVOKE ALL ON FUNCTION public.certify_conversation_coverage(uuid) FROM PUBLIC;
