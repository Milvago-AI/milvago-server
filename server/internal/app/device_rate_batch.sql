-- A frame charges counters once per device and route in one database minute.
-- No response may admit work before the transaction commits.
CREATE OR REPLACE FUNCTION public.consume_device_rate_batch(
 p_org uuid,p_devices uuid[],p_digests bytea[],p_routes text[])
RETURNS smallint[] LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path=pg_catalog AS $batch$
DECLARE n integer:=cardinality(p_devices); results smallint[]; pinned_devices uuid[]; request_index integer;
 minute timestamptz; invalid_route boolean;
 previous text:=current_setting('milvago.organization_id',true);
BEGIN
 IF n>64 OR cardinality(p_digests)<>n OR cardinality(p_routes)<>n
 OR (n>0 AND (array_ndims(p_devices)<>1 OR array_lower(p_devices,1)<>1
  OR array_ndims(p_digests)<>1 OR array_lower(p_digests,1)<>1
  OR array_ndims(p_routes)<>1 OR array_lower(p_routes,1)<>1))
 OR octet_length(array_send(p_devices))::bigint+octet_length(array_send(p_digests))
  +octet_length(array_send(p_routes))>1048576 THEN
  RAISE EXCEPTION 'invalid device admission batch' USING ERRCODE='22023';
 END IF;
 IF array_position(p_devices,NULL) IS NOT NULL OR array_position(p_digests,NULL) IS NOT NULL
 OR array_position(p_routes,NULL) IS NOT NULL THEN
  RAISE EXCEPTION 'null device admission descriptor' USING ERRCODE='22023';
 END IF;
 IF n=0 THEN RETURN '{}'::smallint[]; END IF;
 IF EXISTS(SELECT 1 FROM unnest(p_digests) digest WHERE octet_length(digest)<>32) THEN
  RAISE EXCEPTION 'invalid device admission credential' USING ERRCODE='22023';
 END IF;
 PERFORM set_config('milvago.organization_id',p_org::text,true);
 -- Deletion locks the parent before cascading into counters. Pin authorized
 -- devices before any counter, including when one route already has a counter
 -- and another route needs its first foreign-key check. Invalid credentials
 -- must not pin somebody else's device. The organization pin also serializes
 -- its cascading deletion before these sorted device pins.
 PERFORM 1 FROM public.organizations o WHERE o.id=p_org FOR KEY SHARE;
 SELECT array_agg(locked.id) INTO pinned_devices FROM (
  SELECT d.id FROM public.devices d
  WHERE d.organization_id=p_org AND d.id=ANY(p_devices) AND d.status='approved'
  AND EXISTS(SELECT 1 FROM unnest(p_devices,p_digests) r(device_id,digest)
   WHERE r.device_id=d.id AND r.digest=d.credential_hash)
  ORDER BY d.id FOR KEY SHARE
 ) locked;
 -- For short frames, the existing per-request function uses less CPU.
 IF n<8 THEN
  results:=array_fill(0::smallint,ARRAY[n]);
  FOR request_index IN SELECT ord.i FROM generate_series(1,n) ord(i)
   ORDER BY p_devices[ord.i],p_routes[ord.i],ord.i
  LOOP
   results[request_index]:=public.consume_device_rate_budget(
    p_org,p_devices[request_index],p_digests[request_index],p_routes[request_index]);
  END LOOP;
  PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
  RETURN results;
 END IF;
 minute:=date_trunc('minute',clock_timestamp());
 -- Use the row version locked by ON CONFLICT to count how many requests won
 -- quota, then give those slots to the first eligible positions in each key.
 WITH requests AS MATERIALIZED (
  SELECT r.device_id,r.route,r.ordinality,d.id IS NOT NULL AS authorized,q.budget
  FROM unnest(p_devices,p_digests,p_routes) WITH ORDINALITY r(device_id,digest,route,ordinality)
  LEFT JOIN public.devices d ON d.organization_id=p_org AND d.id=r.device_id
   AND d.id=ANY(pinned_devices) AND d.credential_hash=r.digest AND d.status='approved'
  LEFT JOIN public.device_rate_routes q ON q.route=r.route
 ), eligible AS MATERIALIZED (
  SELECT device_id,route,ordinality,budget,
   row_number() OVER(PARTITION BY device_id,route ORDER BY ordinality) AS position
  FROM requests WHERE authorized AND budget IS NOT NULL
 ), invalid AS MATERIALIZED (
  SELECT EXISTS(SELECT 1 FROM requests WHERE authorized AND budget IS NULL) AS found
 ), charged AS (
  INSERT INTO public.device_rate_counters AS c(organization_id,device_id,route,window_start,hits)
  SELECT p_org,device_id,route,minute,least(count(*)::integer,budget)
  FROM eligible WHERE NOT (SELECT invalid.found FROM invalid)
  GROUP BY device_id,route,budget ORDER BY device_id,route
  ON CONFLICT(organization_id,device_id,route) DO UPDATE
  SET window_start=excluded.window_start,hits=CASE WHEN c.window_start<excluded.window_start THEN excluded.hits
   ELSE least(c.hits+excluded.hits,(SELECT q.budget FROM public.device_rate_routes q WHERE q.route=excluded.route)) END
  WHERE c.window_start<excluded.window_start OR (c.window_start=excluded.window_start
   AND c.hits<(SELECT q.budget FROM public.device_rate_routes q WHERE q.route=excluded.route))
  RETURNING new.device_id,new.route,
   new.hits-CASE WHEN old.window_start=new.window_start THEN old.hits ELSE 0 END AS granted
 )
 SELECT array_agg((CASE WHEN NOT r.authorized THEN -1 WHEN e.position<=c.granted THEN 1 ELSE 0 END)::smallint ORDER BY r.ordinality),
  (SELECT invalid.found FROM invalid) INTO results,invalid_route
 FROM requests r LEFT JOIN eligible e ON e.ordinality=r.ordinality
 LEFT JOIN charged c ON c.device_id=e.device_id AND c.route=e.route;
 IF invalid_route THEN
  RAISE EXCEPTION 'unknown device admission route' USING ERRCODE='22023';
 END IF;
 PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
 RETURN results;
END $batch$;
REVOKE ALL ON FUNCTION public.consume_device_rate_batch(uuid,uuid[],bytea[],text[]) FROM PUBLIC;
