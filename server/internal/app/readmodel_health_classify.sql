-- Publication and clock maintenance must use the same boundary arithmetic.
-- This entry has no table authority and is never granted to a service role.
CREATE OR REPLACE FUNCTION public.health_provider_state(received timestamptz,observed timestamptz,expiry timestamptz,
 retained_until timestamptz,business_floor timestamptz,window_hours integer,data_days integer,at_time timestamptz)
RETURNS TABLE(stream smallint,transition_at timestamptz)
LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER PARALLEL SAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' COST 1 ROWS 1 AS $state$
 WITH limits AS(
 SELECT greatest(received,observed-interval '1 minute') active_from,
 observed+window_hours*interval '1 hour' current_until,
 observed+(window_hours+168)*interval '1 hour' previous_until,
 received+data_days*interval '24 hours'+interval '1 microsecond' receipt_until), classified AS(
 SELECT l.*,CASE WHEN received<business_floor OR l.receipt_until<=at_time OR expiry<=at_time
 OR retained_until<=at_time OR l.active_from>at_time OR l.previous_until<=at_time THEN 0
 WHEN l.current_until>at_time THEN 1 ELSE 2 END::smallint AS stream FROM limits l)
 SELECT c.stream,CASE WHEN c.stream=1 THEN least(c.current_until,c.receipt_until,expiry,retained_until)
 WHEN c.stream=2 THEN least(c.previous_until,c.receipt_until,expiry,retained_until)
 WHEN c.active_from>at_time THEN least(c.active_from,c.receipt_until,expiry,retained_until)
 ELSE least(c.receipt_until,expiry,retained_until) END FROM classified c;
$state$;
REVOKE ALL ON FUNCTION public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.classify_health_provider_reports(tenant uuid,keys jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $classify$
DECLARE active_generation bigint; epoch public.health_provider_epochs%ROWTYPE;
 devices uuid[]; locked integer; invalid boolean; changed bigint;
BEGIN
 active_generation:=public.require_health_provider_epoch_lock(tenant);
 IF jsonb_typeof(keys)<>'array' OR octet_length(keys::text)>16384 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health classification page';
 END IF;
 IF jsonb_array_length(keys)>32 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health classification exceeds its report bound'; END IF;
 IF jsonb_array_length(keys)=0 THEN RETURN 0; END IF;
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health classification organization unavailable'; END IF;
 SELECT array_agg(DISTINCT k.device ORDER BY k.device) INTO devices FROM jsonb_to_recordset(keys) k(device uuid);
 SELECT count(*) INTO locked FROM public.readmodel_lock_devices(tenant,devices,false);
 IF locked<>cardinality(devices) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health classification devices unavailable'; END IF;
 LOCK TABLE public.health_provider_observations IN ROW EXCLUSIVE MODE NOWAIT;
 IF to_regprocedure('public.require_health_provider_observation_writers()') IS NOT NULL THEN
  PERFORM public.require_health_provider_observation_writers();
 ELSIF EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND (confrelid='public.health_provider_observations'::regclass
 OR confrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND (tgrelid='public.health_provider_observations'::regclass
 OR tgrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass))) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health classification has unsupported dependent artifacts';
 END IF;
 SELECT coalesce(bool_or(n>128),false) INTO invalid FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT count(*) n FROM(SELECT 1 FROM public.health_provider_observations h
 WHERE h.organization_id=tenant AND h.device_id=k.device AND h.report_id=k.id AND h.received_at=k.at LIMIT 129) bounded) existing;
 IF invalid THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health classification retained report exceeds its provider bound'; END IF;
 SELECT * INTO STRICT epoch FROM public.health_provider_epochs e WHERE e.organization_id=tenant AND e.generation=active_generation;
 WITH states AS MATERIALIZED(
 SELECT h.device_id,h.report_id,h.received_at,h.provider,s.stream,s.transition_at
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz)
 JOIN public.health_provider_observations h ON h.organization_id=tenant AND h.device_id=k.device AND h.report_id=k.id AND h.received_at=k.at
 LEFT JOIN LATERAL public.health_provider_state(h.received_at,h.window_end,h.expires_at,h.until_at,
 coalesce(epoch.business_floor,'-infinity'::timestamptz),epoch.window_hours,epoch.data_days,statement_timestamp()) s ON true)
 UPDATE public.health_provider_observations h SET generation=active_generation,stream=s.stream,transition_at=s.transition_at
 FROM states s WHERE h.organization_id=tenant AND h.device_id=s.device_id AND h.report_id=s.report_id
 AND h.received_at=s.received_at AND h.provider=s.provider
 AND (h.generation,h.stream,h.transition_at) IS DISTINCT FROM (active_generation,s.stream,s.transition_at);
 GET DIAGNOSTICS changed=ROW_COUNT;
 IF changed>jsonb_array_length(keys)*128 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health classification exceeded its row bound'; END IF;
 RETURN changed;
END $classify$;
REVOKE ALL ON FUNCTION public.classify_health_provider_reports(uuid,jsonb) FROM PUBLIC;
