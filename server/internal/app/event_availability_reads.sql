-- Existence checks do not need encrypted text or full decision arrays. Custom
-- point plans know the fact date before acquiring native partition locks.
CREATE OR REPLACE FUNCTION public.retained_content_available(requested_org uuid,requested_device uuid,requested_event uuid,event_time timestamptz)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $content_available$
DECLARE available boolean;
BEGIN
 IF requested_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'content availability scope mismatch' USING ERRCODE='42501';
 END IF;
 IF to_regprocedure('public.content_hour_empty(uuid,uuid,timestamptz)') IS NOT NULL THEN
  EXECUTE 'SELECT public.content_hour_empty($1,$2,$3)' INTO available USING requested_org,requested_device,event_time;
  IF available THEN RETURN false; END IF;
 END IF;
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.shadow_content c WHERE c.organization_id=$1 AND c.device_id=$2
 AND c.event_id=$3 AND c.event_occurred_at=$4 AND c.expires_at>now())'
 INTO available USING requested_org,requested_device,requested_event,event_time;
 RETURN available;
END $content_available$;

CREATE OR REPLACE FUNCTION public.retained_dlp_available(requested_org uuid,requested_device uuid,requested_event uuid)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $dlp_available$
DECLARE receipt record; available boolean;
BEGIN
 IF requested_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'DLP availability scope mismatch' USING ERRCODE='42501';
 END IF;
 FOR receipt IN SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
 WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event LOOP
  EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=$1 AND d.id=$2
 AND d.occurred_at=$3 AND d.device_id=$4 AND d.event_id=$5 AND d.expires_at>now())'
  INTO available USING requested_org,receipt.decision_id,receipt.occurred_at,requested_device,requested_event;
  IF available THEN RETURN true; END IF;
 END LOOP;
 RETURN false;
END $dlp_available$;

-- Page-selected keys share one registry query. Only physically live receipts
-- produce a request position; no coarse or expired-evidence existence leaks.
CREATE OR REPLACE FUNCTION public.retained_dlp_available_bulk(requested_org uuid,requested_devices uuid[],requested_events uuid[])
RETURNS TABLE(request_index integer)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $dlp_available_bulk$
DECLARE receipt record; available boolean; last_available integer:=0;
BEGIN
 IF requested_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'DLP availability scope mismatch' USING ERRCODE='42501';
 END IF;
 IF cardinality(requested_devices) NOT BETWEEN 1 AND 256 OR cardinality(requested_devices)<>cardinality(requested_events)
 OR array_ndims(requested_devices)<>1 OR array_ndims(requested_events)<>1
 OR array_lower(requested_devices,1)<>1 OR array_lower(requested_events,1)<>1 THEN
  RAISE EXCEPTION 'invalid DLP availability batch dimensions' USING ERRCODE='22023';
 END IF;
 IF array_position(requested_devices,NULL::uuid) IS NOT NULL OR array_position(requested_events,NULL::uuid) IS NOT NULL THEN
  RAISE EXCEPTION 'invalid DLP availability batch key' USING ERRCODE='22023';
 END IF;
 FOR receipt IN
  SELECT k.n::integer AS position,k.device_id,k.event_id,r.decision_id,r.occurred_at
  FROM unnest(requested_devices,requested_events) WITH ORDINALITY k(device_id,event_id,n)
  JOIN LATERAL (
   SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
   WHERE r.organization_id=requested_org AND r.device_id=k.device_id AND r.event_id=k.event_id OFFSET 0
  ) r ON true ORDER BY k.n
 LOOP
  IF receipt.position=last_available THEN CONTINUE; END IF;
  EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=$1 AND d.id=$2
 AND d.occurred_at=$3 AND d.device_id=$4 AND d.event_id=$5 AND d.expires_at>now())'
  INTO available USING requested_org,receipt.decision_id,receipt.occurred_at,receipt.device_id,receipt.event_id;
  IF available THEN
   last_available:=receipt.position;request_index:=receipt.position;RETURN NEXT;
  END IF;
 END LOOP;
 RETURN;
END $dlp_available_bulk$;

REVOKE ALL ON FUNCTION public.retained_content_available(uuid,uuid,uuid,timestamptz),public.retained_dlp_available(uuid,uuid,uuid),public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) FROM PUBLIC;
