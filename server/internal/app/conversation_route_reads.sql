-- Models prove publication, never permission. The HTTP wrapper still acquires
-- individual-read authorization and the privacy/source pins checked below.
CREATE OR REPLACE FUNCTION public.read_conversation_route_groups(tenant uuid,requested_from timestamptz,requested_to timestamptz,requested_source text,retained boolean)
RETURNS TABLE(organization_id uuid,device_id uuid,group_key text,last_at timestamptz,has_messages boolean,ready boolean,source text,tool text,provider text)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $route_groups$
DECLARE floor_at timestamptz; lower_at timestamptz; upper_at timestamptz; now_at timestamptz:=statement_timestamp();
 dirty_devices uuid[];dirty_buckets timestamptz[];scope_from timestamptz;query text;emitted bigint;
 source_limit bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='conversation routing organization scope mismatch';
 END IF;
 IF NOT isfinite(requested_from) OR NOT isfinite(requested_to) OR requested_from>requested_to
 OR requested_to-requested_from>interval '31 days' OR requested_source NOT IN ('','browser','native') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid conversation routing interval or source';
 END IF;
 IF to_regprocedure('public.require_conversation_global_read_coverage(uuid)') IS NULL THEN
  RETURN QUERY SELECT tenant,NULL::uuid,NULL::text,NULL::timestamptz,false,false,NULL::text,NULL::text,NULL::text;RETURN;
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
 floor_at:=public.conversation_retained_after();
 lower_at:=greatest(requested_from,floor_at);upper_at:=least(requested_to,now_at);
 IF NOT EXISTS(SELECT 1 FROM public.readmodel_conversation_routes_coverage c WHERE c.organization_id=tenant
  AND c.covered_from<=date_trunc('day',floor_at,'UTC') AND c.covered_to>=date_trunc('day',now_at,'UTC')+interval '24 hours')
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant AND e.phase<>'idle')
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_collation c ON c.oid=a.attcollation
  WHERE a.attrelid='public.shadow_events'::regclass AND a.attname IN ('source','tool','provider','conversation_id','correlation_id') AND NOT c.collisdeterministic) THEN
  RETURN QUERY SELECT tenant,NULL::uuid,NULL::text,NULL::timestamptz,false,false,NULL::text,NULL::text,NULL::text;RETURN;
 END IF;
 IF upper_at<lower_at THEN
  RETURN QUERY SELECT tenant,NULL::uuid,NULL::text,NULL::timestamptz,false,true,NULL::text,NULL::text,NULL::text;RETURN;
 END IF;
 scope_from:=CASE WHEN retained THEN floor_at ELSE lower_at END;
 IF EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.family='shadow'
  AND NOT w.device_scoped AND (w.dirty_models&2)=2 AND w.bucket_start<=upper_at+interval '24 hours' AND w.bucket_start>=date_trunc('day',scope_from,'UTC')) THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='conversation routing scope is being rebuilt';
 END IF;
 -- Correct whole hours together. Source writes and these dirty markers commit
 -- atomically, and a worker acknowledges only after the summaries commit.
 SELECT array_agg(d.device_id ORDER BY d.device_id,d.bucket_start),array_agg(d.bucket_start ORDER BY d.device_id,d.bucket_start)
 INTO dirty_devices,dirty_buckets FROM (
  SELECT w.device_id,w.bucket_start FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.family='shadow'
  AND w.device_scoped AND (w.dirty_models&2)=2 AND w.bucket_start>=date_trunc('hour',scope_from,'UTC')
  AND w.bucket_start<=CASE WHEN retained THEN now_at ELSE upper_at END
  UNION
  SELECT h.device_id,h.bucket_start FROM public.readmodel_conversation_route_hours h
  WHERE h.organization_id=tenant AND h.last_at>=scope_from AND h.first_at<=CASE WHEN retained THEN now_at ELSE upper_at END
  -- Validated first/last timestamps belong to this hour. A boundary can only
  -- cross its own hour; all other exact predicates remain necessary below.
  AND h.bucket_start=ANY(ARRAY[date_trunc('hour',lower_at,'UTC'),date_trunc('hour',upper_at,'UTC')]
   ||CASE WHEN retained THEN ARRAY[date_trunc('hour',floor_at,'UTC'),date_trunc('hour',now_at,'UTC')] ELSE '{}'::timestamptz[] END)
  AND ((h.first_at<lower_at AND h.last_at>=lower_at) OR (h.first_at<=upper_at AND h.last_at>upper_at)
   OR (retained AND ((h.first_at<floor_at AND h.last_at>=floor_at) OR (h.first_at<=now_at AND h.last_at>now_at))))
  LIMIT 8193
 ) d;
 IF cardinality(dirty_devices)>8192 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='conversation routing dirty-hour limit exceeded';
 END IF;
 IF EXISTS(SELECT 1 FROM public.readmodel_conversation_route_hours h WHERE h.organization_id=tenant AND h.unsafe
  AND h.bucket_start>=date_trunc('hour',scope_from,'UTC')
  AND h.bucket_start<=date_trunc('hour',CASE WHEN retained THEN now_at ELSE upper_at END,'UTC')
  AND h.last_at>=scope_from AND h.first_at<=CASE WHEN retained THEN now_at ELSE upper_at END
  AND NOT EXISTS(SELECT 1 FROM unnest(dirty_devices,dirty_buckets) d(device,bucket) WHERE (d.device,d.bucket)=(h.device_id,h.bucket_start))) THEN
  RETURN QUERY SELECT tenant,NULL::uuid,NULL::text,NULL::timestamptz,false,false,NULL::text,NULL::text,NULL::text;RETURN;
 END IF;
 query:=$route_query$
 WITH corrected AS MATERIALIZED (SELECT * FROM unnest($7::uuid[],$8::timestamptz[]) d(device,bucket)),
 source AS MATERIALIZED (
  SELECT e.device_id,e.conversation_id,e.occurred_at,e.kind,e.characters,e.correlation_id,e.source,e.tool,e.provider
  FROM corrected d CROSS JOIN LATERAL (
   SELECT e.device_id,e.conversation_id,e.occurred_at,e.kind,e.characters,e.correlation_id,e.source,e.tool,e.provider
   FROM public.shadow_event_metadata e
   WHERE e.organization_id=$1 AND e.device_id=d.device
    AND e.occurred_at>=d.bucket AND e.occurred_at<d.bucket+interval '1 hour'
    AND e.occurred_at>=$4 AND e.occurred_at<=$5
    AND ($6='' OR e.source=$6) AND e.source IN ('browser','native')
    AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
   -- Preserve the parameterized hour lookup: flattening can scan a device's
   -- entire retained history before testing its dirty-hour join predicate.
   OFFSET 0
  ) e
  LIMIT $10
 )
 $route_query$;
 IF cardinality(dirty_devices)>2048 THEN
  source_limit:=16385;
 END IF;
 query:=query||$route_values$
 , source_status AS MATERIALIZED (
  SELECT coalesce(bool_or(conversation_id='' OR (kind='prompt' AND characters=0 AND correlation_id<>'')
   OR octet_length(tool)>800 OR octet_length(provider)>800 OR octet_length(conversation_id)>800
   OR octet_length(tool)+octet_length(provider)+octet_length(conversation_id)>1600),false) AS unsafe,
  $10::bigint IS NULL OR count(*)<$10 AS within_budget FROM source
 ), period_values AS (
  SELECT r.device_id,r.conversation_id,r.source,r.tool,r.provider,r.last_at,r.has_messages FROM public.readmodel_conversation_routes r
  WHERE r.organization_id=$1 AND r.bucket_start>=date_trunc('hour',$2,'UTC') AND r.bucket_start<=date_trunc('hour',$3,'UTC')
   AND r.first_at>=$2 AND r.last_at<=$3 AND ($6='' OR r.source=$6)
   AND NOT EXISTS(SELECT 1 FROM corrected d WHERE (d.device,d.bucket)=(r.device_id,r.bucket_start))
  UNION ALL
  SELECT s.device_id,s.conversation_id,s.source,s.tool,s.provider,max(s.occurred_at),bool_or(s.kind IN ('prompt','response'))
  FROM source s WHERE s.occurred_at>=$2 AND s.occurred_at<=$3 GROUP BY s.device_id,s.conversation_id,s.source,s.tool,s.provider
 ), matched AS MATERIALIZED (
  SELECT p.device_id,p.conversation_id,CASE WHEN $9 THEN p.source ELSE '' END AS source,CASE WHEN $9 THEN p.tool ELSE '' END AS tool,CASE WHEN $9 THEN p.provider ELSE '' END AS provider,max(p.last_at) AS last_at,bool_or(p.has_messages) AS has_messages FROM period_values p
  GROUP BY p.device_id,p.conversation_id,3,4,5
 )
 $route_values$;
 IF retained THEN
  query:=query||$route_retained$
  ,source_groups AS MATERIALIZED (
   SELECT s.device_id,s.conversation_id,s.source,s.tool,s.provider,max(s.occurred_at) AS last_at,bool_or(s.kind IN ('prompt','response')) AS has_messages
   FROM source s GROUP BY s.device_id,s.conversation_id,s.source,s.tool,s.provider
  ), retained_groups AS (
   SELECT m.device_id,m.conversation_id,m.source,m.tool,m.provider,greatest(m.last_at,c.last_at,s.last_at) AS last_at,
    coalesce(m.has_messages,false) OR coalesce(s.has_messages,false) OR coalesce(c.has_messages,false) OR EXISTS(
     SELECT 1 FROM public.readmodel_conversation_routes r WHERE r.organization_id=$1 AND r.device_id=m.device_id
      AND r.conversation_id=m.conversation_id AND r.source=m.source AND r.tool=m.tool AND r.provider=m.provider AND r.has_messages AND r.first_at>=$4 AND r.last_at<=$5
      AND ($6='' OR r.source=$6) AND NOT EXISTS(SELECT 1 FROM corrected d WHERE (d.device,d.bucket)=(r.device_id,r.bucket_start))
    ) AS has_messages
   FROM matched m LEFT JOIN source_groups s ON (s.device_id,s.conversation_id,s.source,s.tool,s.provider)=(m.device_id,m.conversation_id,m.source,m.tool,m.provider)
   LEFT JOIN LATERAL (
    -- The selected period already proves a retained timestamp and positive message flag.
    -- Only a later clean header can advance it; older messages retain their EXISTS proof.
    SELECT r.last_at,r.has_messages FROM public.readmodel_conversation_routes r WHERE r.organization_id=$1 AND r.device_id=m.device_id AND r.last_at>$3
     AND ($5-$3>interval '2 hours' OR EXISTS(
      SELECT 1 FROM public.readmodel_conversation_route_hours h
      WHERE h.organization_id=$1 AND h.bucket_start BETWEEN date_trunc('hour',$3,'UTC') AND date_trunc('hour',$5,'UTC')
      AND h.last_at>$3 AND h.first_at<=$5
      AND NOT EXISTS(SELECT 1 FROM corrected d WHERE (d.device,d.bucket)=(h.device_id,h.bucket_start))))
     AND r.conversation_id=m.conversation_id AND r.source=m.source AND r.tool=m.tool AND r.provider=m.provider AND r.first_at>=$4 AND r.last_at<=$5 AND ($6='' OR r.source=$6)
     AND NOT EXISTS(SELECT 1 FROM corrected d WHERE (d.device,d.bucket)=(r.device_id,r.bucket_start))
    ORDER BY r.last_at DESC LIMIT 1
   ) c ON true
  ) SELECT $1,g.device_id,'conv:'||g.conversation_id,g.last_at,g.has_messages,true,g.source,g.tool,g.provider FROM retained_groups g
   WHERE (SELECT within_budget AND NOT unsafe FROM source_status)
 $route_retained$;
 ELSE
  query:=query||$route_period$
  SELECT $1,m.device_id,'conv:'||m.conversation_id,m.last_at,m.has_messages,true,m.source,m.tool,m.provider FROM matched m
   WHERE (SELECT within_budget AND NOT unsafe FROM source_status)
 $route_period$;
 END IF;
 query:=query||$route_end$
 UNION ALL SELECT $1,NULL::uuid,NULL::text,NULL::timestamptz,false,NOT unsafe,NULL::text,NULL::text,NULL::text
 FROM source_status WHERE within_budget
 LIMIT 100002
 $route_end$;
 RETURN QUERY EXECUTE query USING tenant,lower_at,upper_at,scope_from,CASE WHEN retained THEN now_at ELSE upper_at END,
  requested_source,coalesce(dirty_devices,'{}'::uuid[]),coalesce(dirty_buckets,'{}'::timestamptz[]),retained,source_limit;
 GET DIAGNOSTICS emitted=ROW_COUNT;
 -- An in-budget read always emits its readiness row, even for an empty result.
 -- Overflow suppresses both the result and readiness row from the same source.
 IF source_limit IS NOT NULL AND emitted=0 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='conversation routing source row limit exceeded';
 END IF;
 IF emitted>100001 THEN
  RAISE EXCEPTION USING ERRCODE='53400',MESSAGE='conversation routing group limit exceeded';
 END IF;
END $route_groups$;
REVOKE ALL ON FUNCTION public.read_conversation_route_groups(uuid,timestamptz,timestamptz,text,boolean) FROM PUBLIC;
