CREATE TABLE IF NOT EXISTS public.audit_registry (
 id uuid PRIMARY KEY,
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 occurred_at timestamptz NOT NULL,
 admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id()
) PARTITION BY HASH(id);
ALTER TABLE public.audit_registry ADD COLUMN IF NOT EXISTS admitted_xid xid8 NOT NULL DEFAULT '3'::xid8;
ALTER TABLE public.audit_registry ALTER COLUMN admitted_xid SET DEFAULT pg_current_xact_id();
ALTER TABLE public.audit_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_registry FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.audit_registry;
CREATE POLICY tenant ON public.audit_registry
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.audit_registry FROM PUBLIC;
DO $leaves$
DECLARE n integer; name text;
BEGIN
 FOR n IN 0..15 LOOP
  name := 'audit_registry_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.audit_registry FOR VALUES WITH (MODULUS 16, REMAINDER %s)',name,n);
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',name);
 END LOOP;
END $leaves$;

CREATE OR REPLACE FUNCTION public.register_audit_fact() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $register$
BEGIN
 INSERT INTO public.audit_registry(id,organization_id,occurred_at,admitted_xid)
 VALUES(NEW.id,NEW.organization_id,NEW.occurred_at,pg_current_xact_id()) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'audit identity is already registered' USING ERRCODE='23505',CONSTRAINT='audit_registry_pkey'; END IF;
 RETURN NEW;
END $register$;
REVOKE ALL ON FUNCTION public.register_audit_fact() FROM PUBLIC;
CREATE OR REPLACE TRIGGER register_audit_fact BEFORE INSERT ON public.audit
 FOR EACH ROW EXECUTE FUNCTION public.register_audit_fact();

CREATE OR REPLACE FUNCTION public.retained_audit_time(requested_org uuid,requested_id uuid)
 RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $locator$
DECLARE anchor timestamptz; retained boolean;
BEGIN
 SELECT r.occurred_at INTO anchor FROM public.audit_registry r WHERE r.organization_id=requested_org AND r.id=requested_id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.audit a WHERE a.organization_id=$1 AND a.id=$2 AND a.occurred_at=$3)'
 INTO retained USING requested_org,requested_id,anchor;
 IF retained THEN RETURN anchor; END IF;
 RETURN NULL;
END;
$locator$;
REVOKE ALL ON FUNCTION public.retained_audit_time(uuid,uuid) FROM PUBLIC;

ALTER TABLE public.privacy_audit_outbox ADD COLUMN IF NOT EXISTS audit_occurred_at timestamptz;
CREATE INDEX IF NOT EXISTS privacy_audit_time_backfill ON public.privacy_audit_outbox(organization_id,audit_id) WHERE audit_occurred_at IS NULL;
CREATE INDEX IF NOT EXISTS privacy_audit_retirement ON public.privacy_audit_outbox(organization_id,audit_occurred_at,audit_id) WHERE audit_occurred_at IS NOT NULL;
CREATE OR REPLACE FUNCTION public.bind_privacy_audit_time() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bind$
DECLARE anchor timestamptz;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.audit_id) IS DISTINCT FROM (OLD.organization_id,OLD.audit_id)
   OR (OLD.audit_occurred_at IS NOT NULL AND NEW.audit_occurred_at IS DISTINCT FROM OLD.audit_occurred_at) THEN
   RAISE EXCEPTION 'audit outbox identity and time are immutable' USING ERRCODE='22023';
  END IF;
 END IF;
 anchor := public.retained_audit_time(NEW.organization_id,NEW.audit_id);
 IF anchor IS NULL THEN RAISE EXCEPTION 'retained audit reference is missing' USING ERRCODE='23503'; END IF;
 IF NEW.audit_occurred_at IS NOT NULL AND NEW.audit_occurred_at<>anchor THEN
  RAISE EXCEPTION 'audit time differs from its stable locator' USING ERRCODE='22023';
 END IF;
 NEW.audit_occurred_at := anchor;
 RETURN NEW;
END $bind$;
REVOKE ALL ON FUNCTION public.bind_privacy_audit_time() FROM PUBLIC;
CREATE OR REPLACE TRIGGER bind_privacy_audit_time BEFORE INSERT OR UPDATE ON public.privacy_audit_outbox
 FOR EACH ROW EXECUTE FUNCTION public.bind_privacy_audit_time();
