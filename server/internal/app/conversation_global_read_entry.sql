-- Certification proves publication, not permission. The application already
-- authenticates and authorizes this request, and retains its privacy/source
-- pins. Refuse a lost initial fence instead of silently using partial models.
CREATE OR REPLACE FUNCTION public.require_conversation_global_read_coverage(tenant uuid)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $read_coverage$
DECLARE lower_at timestamptz; upper_at timestamptz; ready boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation read organization scope mismatch';
 END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation'
 AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation read requires its source pin and fresh statement';
 END IF;
 IF NOT EXISTS(WITH key AS(SELECT hashtextextended('milvago-barrier:'||tenant::text,0) AS id)
 SELECT 1 FROM pg_locks l,key k WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.objsubid=1 AND l.mode IN('ShareLock','ExclusiveLock')
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation read requires its privacy pin';
 END IF;
 SELECT b.covered_from,b.covered_to INTO lower_at,upper_at FROM public.conversation_global_source_bounds(tenant) b;
 SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_coverage c
 JOIN public.readmodel_conversation_global_bootstrap b USING(organization_id)
 WHERE c.organization_id=tenant AND c.enumeration='device_hours_v3'
 AND c.covered_from<=lower_at AND c.covered_to>=upper_at
 AND b.covered_from<=lower_at AND b.covered_to>=upper_at AND b.barrier_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.family='shadow'
 AND w.device_scoped AND (w.dirty_models&2)=2 AND w.queued_at<=b.barrier_at)) INTO ready;
 IF ready IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_conversation_global_coverage',MESSAGE='global conversation initial publication is not ready';
 END IF;
END $read_coverage$;
REVOKE ALL ON FUNCTION public.require_conversation_global_read_coverage(uuid) FROM PUBLIC;

-- Forward/projected requests contain current normalized chronology keys;
-- inverse requests contain final group keys. Raw aliases are member output.
CREATE OR REPLACE FUNCTION public.read_conversation_global_bulk(tenant uuid,p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_key_sets jsonb,mode integer)
RETURNS TABLE(request_index integer,initial_key text,group_key text,raw_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 4096
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $read_global$
BEGIN
 RETURN QUERY SELECT * FROM public.conversation_global_api_bulk_map(tenant,p_devices,p_sources,p_tools,p_providers,p_key_sets,mode);
END $read_global$;
REVOKE ALL ON FUNCTION public.read_conversation_global_bulk(uuid,uuid[],text[],text[],text[],jsonb,integer) FROM PUBLIC;

-- Named-only source can carry a correlation without any raw orphan directory
-- key. Resolve its clean ordered hourly minimum and replace policy/dirty hours
-- from source once per scope, rather than assuming a raw alias row exists.
CREATE OR REPLACE FUNCTION public.conversation_global_correlation_bulk_map(tenant uuid,p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_keys text[])
RETURNS TABLE(request_index integer,conversation_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $global_correlations$
DECLARE request record; scope record; item record; requests jsonb; hours timestamptz[];
 active_phase text; retired_day timestamptz; emitted integer:=0; emitted_bytes bigint:=0;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global correlation organization scope mismatch';
 END IF;
 IF cardinality(p_devices)>256 OR cardinality(p_devices)<>cardinality(p_sources) OR cardinality(p_devices)<>cardinality(p_tools)
 OR cardinality(p_devices)<>cardinality(p_providers) OR cardinality(p_devices)<>cardinality(p_keys)
 OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_sources))+octet_length(array_send(p_tools))+octet_length(array_send(p_providers))+octet_length(array_send(p_keys))>1048576
 OR (cardinality(p_devices)>0 AND (array_ndims(p_devices)<>1 OR array_lower(p_devices,1)<>1
 OR array_ndims(p_sources)<>1 OR array_lower(p_sources,1)<>1 OR array_ndims(p_tools)<>1 OR array_lower(p_tools,1)<>1
 OR array_ndims(p_providers)<>1 OR array_lower(p_providers,1)<>1 OR array_ndims(p_keys)<>1 OR array_lower(p_keys,1)<>1))
 OR EXISTS(SELECT 1 FROM unnest(p_devices,p_sources,p_tools,p_providers,p_keys) r(device,source,tool,provider,key)
 WHERE r.device IS NULL OR r.source IS NULL OR r.tool IS NULL OR r.provider IS NULL OR r.key IS NULL) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global correlation request batch';
 END IF;
 FOR request IN SELECT r.* FROM unnest(p_devices,p_sources,p_tools,p_providers,p_keys) r(device,source,tool,provider,key) LOOP
  IF octet_length(request.source)>1024 OR octet_length(request.tool)>1024 OR octet_length(request.provider)>1024 OR octet_length(request.key)>4096 THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global correlation request scope or key';
  END IF;
 END LOOP;
 IF cardinality(p_keys)=0 THEN RETURN; END IF;
 PERFORM public.require_conversation_global_read_coverage(tenant);
 SELECT jsonb_agg(jsonb_build_object('request_index',r.n,'device_id',r.device,'source',r.source,'tool',r.tool,'provider',r.provider,'key',r.key) ORDER BY r.n)
 INTO requests FROM unnest(p_devices,p_sources,p_tools,p_providers,p_keys) WITH ORDINALITY r(device,source,tool,provider,key,n);
 SELECT e.phase,e.retiring_day INTO active_phase,retired_day FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 FOR scope IN SELECT DISTINCT r.device_id,r.source,r.tool,r.provider FROM jsonb_to_recordset(requests)
 r(device_id uuid,source text,tool text,provider text,key text) WHERE r.key<>'' ORDER BY 1,2,3,4 LOOP
  hours:=public.conversation_global_correlation_hours(tenant,scope.device_id,scope.source,scope.tool,scope.provider);
  FOR item IN
  WITH wanted AS MATERIALIZED (
   SELECT r.request_index,r.key FROM jsonb_to_recordset(requests)
   r(request_index integer,device_id uuid,source text,tool text,provider text,key text)
   WHERE r.device_id=scope.device_id AND r.source=scope.source AND r.tool=scope.tool AND r.provider=scope.provider AND r.key<>''
  ), days AS MATERIALIZED (
   SELECT array_agg(b.value ORDER BY b.value) AS buckets FROM unnest(hours) b(value) GROUP BY date_trunc('day',b.value,'UTC')
  ), source AS MATERIALIZED (
   SELECT e.correlation_id,e.conversation_id FROM days d CROSS JOIN LATERAL public.conversation_global_eligible_correlation_headers(
    tenant,scope.device_id,scope.source,scope.tool,scope.provider,d.buckets) e
   WHERE e.correlation_id<>'' AND e.conversation_id<>''
  ), current_links AS MATERIALIZED (
   SELECT e.correlation_id,min(e.conversation_id) AS conversation_id FROM source e GROUP BY e.correlation_id
  ), unique_keys AS MATERIALIZED (SELECT DISTINCT w.key FROM wanted w), minima AS MATERIALIZED (
   SELECT k.key,least(c.conversation_id,n.conversation_id) AS conversation_id FROM unique_keys k
   LEFT JOIN current_links n ON n.correlation_id=k.key
   LEFT JOIN LATERAL (
    SELECT h.conversation_id FROM public.readmodel_conversation_correlations h
    WHERE h.organization_id=tenant AND h.device_id=scope.device_id AND h.source=scope.source AND h.tool=scope.tool AND h.provider=scope.provider
    AND h.correlation_id=k.key AND NOT(h.bucket_start=ANY(hours))
    AND (active_phase IS DISTINCT FROM 'committed' OR h.bucket_start<retired_day OR h.bucket_start>=retired_day+interval '24 hours')
    ORDER BY h.conversation_id,h.bucket_start LIMIT 1
   ) c ON true
  ) SELECT w.request_index,m.conversation_id FROM wanted w JOIN minima m USING(key) WHERE m.conversation_id IS NOT NULL ORDER BY w.request_index LOOP
   emitted:=emitted+1;
   emitted_bytes:=emitted_bytes+octet_length(item.conversation_id);
   IF emitted>256 OR emitted_bytes>1048576 OR octet_length(item.conversation_id)>4096 THEN
    RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global correlation result exceeds its bound';
   END IF;
   request_index:=item.request_index; conversation_id:=item.conversation_id; RETURN NEXT;
  END LOOP;
 END LOOP;
END $global_correlations$;
REVOKE ALL ON FUNCTION public.conversation_global_correlation_bulk_map(uuid,uuid[],text[],text[],text[],text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.read_conversation_global_correlations_bulk(tenant uuid,p_devices uuid[],p_sources text[],p_tools text[],p_providers text[],p_keys text[])
RETURNS TABLE(request_index integer,conversation_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $read_global_correlations$
BEGIN
 RETURN QUERY SELECT * FROM public.conversation_global_correlation_bulk_map(tenant,p_devices,p_sources,p_tools,p_providers,p_keys);
END $read_global_correlations$;
REVOKE ALL ON FUNCTION public.read_conversation_global_correlations_bulk(uuid,uuid[],text[],text[],text[],text[]) FROM PUBLIC;
