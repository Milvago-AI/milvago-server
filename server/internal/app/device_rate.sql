-- Authenticated keys are bounded by existing devices and the installed route
-- catalogue. They do not contend on the anonymous-family cardinality row.
CREATE TABLE IF NOT EXISTS public.device_rate_routes (
 route text PRIMARY KEY CHECK(length(route) BETWEEN 1 AND 64),
 budget integer NOT NULL CHECK(budget BETWEEN 1 AND 60000)
);
CREATE TABLE IF NOT EXISTS public.device_rate_counters (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 route text NOT NULL REFERENCES public.device_rate_routes(route),
 window_start timestamptz NOT NULL,
 hits integer NOT NULL CHECK(hits BETWEEN 1 AND 60000),
 PRIMARY KEY(organization_id,device_id,route),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) WITH(fillfactor=80,autovacuum_vacuum_scale_factor=0.01,autovacuum_vacuum_threshold=1000,
 autovacuum_analyze_scale_factor=0.05);
ALTER TABLE public.device_rate_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_rate_counters FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.device_rate_counters;
CREATE POLICY tenant ON public.device_rate_counters
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.device_rate_routes,public.device_rate_counters FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.consume_device_rate_budget(p_org uuid,p_device uuid,p_digest bytea,p_route text)
RETURNS smallint LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog
 SET plan_cache_mode=auto AS $rate$
DECLARE minute timestamptz:=date_trunc('minute',clock_timestamp()); quota integer;
 previous text:=current_setting('milvago.organization_id',true); result smallint;
BEGIN
 IF octet_length(p_digest)<>32 THEN
  RAISE EXCEPTION 'invalid device admission credential' USING ERRCODE='22023';
 END IF;
 PERFORM set_config('milvago.organization_id',p_org::text,true);
 -- Routing hints never authorize a request. Status and credentials are live;
 -- the subsequent request transaction rechecks them under its device row lock.
 SELECT r.budget INTO quota FROM public.devices d
 LEFT JOIN public.device_rate_routes r ON r.route=p_route
 WHERE d.organization_id=p_org AND d.id=p_device AND d.credential_hash=p_digest AND d.status='approved';
 IF NOT FOUND THEN
  result:=-1;
 ELSE
  IF quota IS NULL THEN
   RAISE EXCEPTION 'unknown device admission route' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.device_rate_counters AS c(organization_id,device_id,route,window_start,hits)
  VALUES(p_org,p_device,p_route,minute,1)
  ON CONFLICT(organization_id,device_id,route) DO UPDATE
  SET window_start=excluded.window_start,hits=CASE WHEN c.window_start<excluded.window_start THEN 1 ELSE c.hits+1 END
  WHERE c.window_start<excluded.window_start OR (c.window_start=excluded.window_start AND c.hits<quota);
  IF FOUND THEN result:=1; ELSE result:=0; END IF;
 END IF;
 -- An error rolls this statement back, including its GUC changes. Successful
 -- calls also restore their caller when used inside a larger transaction.
 PERFORM set_config('milvago.organization_id',coalesce(previous,''),true);
 RETURN result;
END $rate$;
REVOKE ALL ON FUNCTION public.consume_device_rate_budget(uuid,uuid,bytea,text) FROM PUBLIC;
