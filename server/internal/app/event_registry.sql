CREATE TABLE IF NOT EXISTS public.event_registry (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 event_id uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 delivery_intent uuid,
 delivery_format smallint,
 PRIMARY KEY(organization_id,device_id,event_id),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
-- During the drained upgrade, every existing receipt is already committed.
-- A constant missing value avoids rewriting the durable anti-replay history.
ALTER TABLE public.event_registry ADD COLUMN IF NOT EXISTS admitted_xid xid8 NOT NULL DEFAULT '3'::xid8;
ALTER TABLE public.event_registry ALTER COLUMN admitted_xid SET DEFAULT pg_current_xact_id();
-- A nullable metadata-only addition preserves existing receipts without rewriting.
ALTER TABLE public.event_registry ADD COLUMN IF NOT EXISTS delivery_intent uuid;
ALTER TABLE public.event_registry ADD COLUMN IF NOT EXISTS delivery_format smallint;
ALTER TABLE public.event_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.event_registry FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.event_registry;
CREATE POLICY tenant ON public.event_registry
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.event_registry FROM PUBLIC;
DO $partitions$
DECLARE n integer; part text;
BEGIN
 FOR n IN 0..15 LOOP
  part := 'event_registry_h' || lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.event_registry FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,n);
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',part);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',part);
  -- Leaf tables intentionally have no runtime grants or policies. Direct reads
  -- deny access; tenant access is always through the partitioned parent.
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',part);
 END LOOP;
END $partitions$;

-- This registry survives fact deletion. Returning NULL on a replay also keeps
-- the ingestion CTE's RETURNING empty, so purged content cannot be recreated.
CREATE OR REPLACE FUNCTION public.register_shadow_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $register$
DECLARE intent uuid; context text; formats text; format smallint; old_intent uuid; old_format smallint;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.device_id,NEW.id,NEW.occurred_at)
    IS DISTINCT FROM (OLD.organization_id,OLD.device_id,OLD.id,OLD.occurred_at) THEN
   RAISE EXCEPTION 'event identity and time are immutable';
  END IF;
  RETURN NEW;
 END IF;
 context := current_setting('milvago.event_delivery_intents',true);
 IF context IS NOT NULL AND context<>'' THEN
  IF octet_length(context)>8192 OR jsonb_typeof(context::jsonb) IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'invalid delivery intent context' USING ERRCODE='22023';
  END IF;
  intent := (context::jsonb->>NEW.id::text)::uuid;
 END IF;
 formats := current_setting('milvago.event_delivery_formats',true);
 IF formats IS NOT NULL AND formats<>'' THEN
  IF octet_length(formats)>4608 OR jsonb_typeof(formats::jsonb) IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'invalid delivery format context' USING ERRCODE='22023';
  END IF;
  IF formats::jsonb ? NEW.id::text AND jsonb_typeof(formats::jsonb->NEW.id::text) IS DISTINCT FROM 'number' THEN
   RAISE EXCEPTION 'invalid delivery format value' USING ERRCODE='22023';
  END IF;
  format := (formats::jsonb->>NEW.id::text)::smallint;
 END IF;
 IF format IS NOT NULL AND (format<>2 OR intent IS NULL
  OR substr(uuid_send(NEW.id),1,6) IS DISTINCT FROM substr(uuid_send(intent),1,6)) THEN
  RAISE EXCEPTION 'invalid temporal delivery format' USING ERRCODE='22023';
 END IF;
 IF intent IS NOT NULL AND (uuid_extract_version(intent) IS DISTINCT FROM 7
  OR uuid_extract_version(NEW.id) IS DISTINCT FROM 8 OR NEW.source<>'browser'
  OR uuid_extract_timestamp(intent)>clock_timestamp()+interval '5 minutes'
  OR uuid_extract_timestamp(intent)<clock_timestamp()-interval '1095 days') THEN
  RAISE EXCEPTION 'invalid event delivery intent' USING ERRCODE='22023';
 END IF;
 INSERT INTO public.event_registry(organization_id,device_id,event_id,occurred_at,admitted_xid,delivery_intent,delivery_format)
 VALUES(NEW.organization_id,NEW.device_id,NEW.id,NEW.occurred_at,pg_current_xact_id(),intent,format)
 ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN
  -- A temporal digest collision must never acknowledge a different capture.
  -- The indexed read is needed only on replay; first admissions keep one write.
  IF format=2 THEN
   SELECT r.delivery_intent,r.delivery_format INTO old_intent,old_format
   FROM public.event_registry r WHERE r.organization_id=NEW.organization_id AND r.device_id=NEW.device_id AND r.event_id=NEW.id;
   IF NOT FOUND OR old_format IS DISTINCT FROM 2 OR old_intent IS DISTINCT FROM intent THEN
    RAISE EXCEPTION 'event delivery identity conflict' USING ERRCODE='MV002',DETAIL=NEW.id::text;
   END IF;
  END IF;
  RETURN NULL;
 END IF;
 RETURN NEW;
END $register$;
REVOKE ALL ON FUNCTION public.register_shadow_event() FROM PUBLIC;
CREATE OR REPLACE TRIGGER register_shadow_event BEFORE INSERT OR UPDATE ON public.shadow_events
 FOR EACH ROW EXECUTE FUNCTION public.register_shadow_event();

CREATE OR REPLACE FUNCTION public.retained_event_time(requested_org uuid,requested_device uuid,requested_event uuid)
 RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $locator$
DECLARE anchor timestamptz; retained boolean;
BEGIN
 SELECT r.occurred_at INTO anchor FROM public.event_registry r
 WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event;
 IF NOT FOUND THEN RETURN NULL; END IF;
 -- Resolve the receipt first: an EXECUTE with the actual timestamp prunes
 -- before locking source relations, including when the caller uses a cache.
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.occurred_at=$4)'
 INTO retained USING requested_org,requested_device,requested_event,anchor;
 IF retained THEN RETURN anchor; END IF;
 RETURN NULL;
END;
$locator$;
REVOKE ALL ON FUNCTION public.retained_event_time(uuid,uuid,uuid) FROM PUBLIC;


-- Completion resolves the original capture before exposing its fact anchor. A
-- legacy ID-only completion must never enrich a temporal capture after a collision.
CREATE OR REPLACE FUNCTION public.retained_event_completion_time(requested_org uuid,requested_device uuid,requested_event uuid,requested_intent uuid,requested_format smallint)
 RETURNS timestamptz LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $completion_locator$
DECLARE anchor timestamptz; retained boolean;
BEGIN
 SELECT r.occurred_at INTO anchor FROM public.event_registry r
 WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event
 AND ((r.delivery_format IS NULL AND requested_format IS NULL AND requested_intent IS NULL)
   OR (r.delivery_format=2 AND requested_format=2 AND r.delivery_intent=requested_intent));
 IF NOT FOUND THEN RETURN NULL; END IF;
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.occurred_at=$4)'
 INTO retained USING requested_org,requested_device,requested_event,anchor;
 IF retained THEN RETURN anchor; END IF;
 RETURN NULL;
END;
$completion_locator$;
REVOKE ALL ON FUNCTION public.retained_event_completion_time(uuid,uuid,uuid,uuid,smallint) FROM PUBLIC;
