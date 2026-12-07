-- Keep the public drill-down contract while sharing one private eligibility
-- statement with platform aggregates. No internal key or model row is exposed.
CREATE OR REPLACE FUNCTION public.read_presence_devices(tenant uuid,host text,requested_from timestamptz,requested_to timestamptz)
RETURNS TABLE(device_id uuid,visits bigint,last_seen timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $presence$
 SELECT f.device_id,sum(f.visits)::bigint,max(f.last_seen)
 FROM public.read_presence_fragments($1,$2,$3,$4) f GROUP BY f.device_id
$presence$;
REVOKE ALL ON FUNCTION public.read_presence_devices(uuid,text,timestamptz,timestamptz) FROM PUBLIC;
