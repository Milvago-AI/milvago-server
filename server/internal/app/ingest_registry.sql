CREATE TABLE IF NOT EXISTS public.ingest_registry (
 family text NOT NULL CHECK(family IN ('health','legacy')),
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 fact_id uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 fingerprint bytea,
 admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 PRIMARY KEY(family,organization_id,device_id,fact_id),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK((family='health' AND fingerprint IS NOT NULL AND octet_length(fingerprint)=32) OR (family='legacy' AND fingerprint IS NULL))
) PARTITION BY HASH(organization_id,device_id);
-- Existing receipts predate admission fences. A constant old committed XID
-- upgrades them without a table rewrite; only new admissions get the live XID.
ALTER TABLE public.ingest_registry ADD COLUMN IF NOT EXISTS admitted_xid xid8 NOT NULL DEFAULT '3'::xid8;
ALTER TABLE public.ingest_registry ALTER COLUMN admitted_xid SET DEFAULT pg_current_xact_id();
ALTER TABLE public.ingest_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ingest_registry FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.ingest_registry;
CREATE POLICY tenant ON public.ingest_registry
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.ingest_registry FROM PUBLIC;
DO $leaves$
DECLARE n integer; name text;
BEGIN
 FOR n IN 0..15 LOOP
  name := 'ingest_registry_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.ingest_registry FOR VALUES WITH (MODULUS 16, REMAINDER %s)',name,n);
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',name);
 END LOOP;
END $leaves$;

CREATE OR REPLACE FUNCTION public.register_retained_ingest() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $register$
DECLARE at timestamptz; previous_at timestamptz; digest bytea;
BEGIN
 IF TG_ARGV[0]='health' THEN
  at := NEW.received_at;
  digest := sha256(convert_to(NEW.payload::text,'UTF8'));
  IF TG_OP='UPDATE' THEN previous_at := OLD.received_at; END IF;
 ELSIF TG_ARGV[0]='legacy' THEN
  at := NEW.occurred_at;
  IF TG_OP='UPDATE' THEN previous_at := OLD.occurred_at; END IF;
 ELSE RAISE EXCEPTION 'unsupported ingestion family';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.device_id,NEW.id) IS DISTINCT FROM (OLD.organization_id,OLD.device_id,OLD.id)
   OR at IS DISTINCT FROM previous_at THEN
   RAISE EXCEPTION 'ingestion identity and time are immutable' USING ERRCODE='22023';
  END IF;
  IF TG_ARGV[0]='health' THEN
   IF NEW.payload IS DISTINCT FROM OLD.payload THEN
   -- A deliberate migration repair must keep the replay receipt consistent.
   -- Application sessions cannot rewrite an acknowledged health payload.
   IF session_user<>current_user THEN
    RAISE EXCEPTION 'acknowledged health payload is immutable' USING ERRCODE='22023';
   END IF;
   UPDATE public.ingest_registry SET fingerprint=digest
    WHERE family='health' AND organization_id=OLD.organization_id AND device_id=OLD.device_id AND fact_id=OLD.id;
   END IF;
  END IF;
  RETURN NEW;
 END IF;
 INSERT INTO public.ingest_registry(family,organization_id,device_id,fact_id,occurred_at,fingerprint,admitted_xid)
 VALUES(TG_ARGV[0],NEW.organization_id,NEW.device_id,NEW.id,at,digest,pg_current_xact_id()) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN NEW;
END $register$;
REVOKE ALL ON FUNCTION public.register_retained_ingest() FROM PUBLIC;
CREATE OR REPLACE TRIGGER register_retained_ingest BEFORE INSERT OR UPDATE ON public.detector_health
 FOR EACH ROW EXECUTE FUNCTION public.register_retained_ingest('health');
CREATE OR REPLACE TRIGGER register_retained_ingest BEFORE INSERT OR UPDATE ON public.events
 FOR EACH ROW EXECUTE FUNCTION public.register_retained_ingest('legacy');

-- A receipt remains usable after the fact has expired. It stores no payload.
CREATE OR REPLACE FUNCTION public.identical_health_receipt(requested_org uuid,requested_device uuid,requested_id uuid,requested_payload jsonb)
 RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $receipt$
 SELECT EXISTS(SELECT 1 FROM public.ingest_registry WHERE family='health'
 AND organization_id=requested_org AND device_id=requested_device AND fact_id=requested_id
 AND fingerprint=sha256(convert_to(requested_payload::text,'UTF8')))
$receipt$;
REVOKE ALL ON FUNCTION public.identical_health_receipt(uuid,uuid,uuid,jsonb) FROM PUBLIC;
