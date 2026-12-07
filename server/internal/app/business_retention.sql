-- A NULL expiry on an existing health report means its original thirty-day
-- policy. Do not rewrite old reports or extend their previously promised life.
ALTER TABLE public.detector_health ADD COLUMN IF NOT EXISTS expires_at timestamptz;
CREATE INDEX IF NOT EXISTS detector_health_expiry ON public.detector_health(organization_id,expires_at,device_id,id);
ALTER TABLE public.discovery_events ALTER COLUMN expires_at DROP DEFAULT;

CREATE OR REPLACE FUNCTION public.business_fact_expiry() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $expiry$
DECLARE days integer; anchor timestamptz;
BEGIN
 SELECT retention_days INTO STRICT days FROM public.settings WHERE organization_id=NEW.organization_id;
 IF TG_ARGV[0]='received_at' THEN anchor := NEW.received_at;
 ELSIF TG_ARGV[0]='occurred_at' THEN anchor := NEW.occurred_at;
 ELSE RAISE EXCEPTION 'unsupported business fact relation';
 END IF;
 -- Explicit shorter expiries remain authoritative. Ingestion cannot extend a
 -- report by replaying it after an administrator changes the setting.
 NEW.expires_at := least(NEW.expires_at,anchor+make_interval(days=>days));
 RETURN NEW;
END $expiry$;
REVOKE ALL ON FUNCTION public.business_fact_expiry() FROM PUBLIC;
CREATE OR REPLACE TRIGGER business_fact_expiry BEFORE INSERT ON public.detector_health
 FOR EACH ROW EXECUTE FUNCTION public.business_fact_expiry('received_at');
CREATE OR REPLACE TRIGGER business_fact_expiry BEFORE INSERT ON public.discovery_events
 FOR EACH ROW EXECUTE FUNCTION public.business_fact_expiry('occurred_at');
