CREATE TABLE IF NOT EXISTS public.conversation_read_floors (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 retained_after timestamptz NOT NULL CHECK(isfinite(retained_after))
);
ALTER TABLE public.conversation_read_floors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.conversation_read_floors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.conversation_read_floors;
CREATE POLICY tenant ON public.conversation_read_floors
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.conversation_read_floors FROM PUBLIC;

-- Freeze the old policy's expired prefix before an increase can move its
-- calculated cutoff backwards. A settings change and its floor commit together.
CREATE OR REPLACE FUNCTION public.advance_conversation_read_floor() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET plan_cache_mode=auto SET jit=off AS $advance$
BEGIN
 IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
 OR NEW.organization_id IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation retention organization scope mismatch' USING ERRCODE='42501';
 END IF;
 INSERT INTO public.conversation_read_floors(organization_id,retained_after)
 VALUES(NEW.organization_id,statement_timestamp()-least(OLD.retention_days,NEW.retention_days)*interval '24 hours')
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=greatest(conversation_read_floors.retained_after,excluded.retained_after);
 RETURN NEW;
END $advance$;
REVOKE ALL ON FUNCTION public.advance_conversation_read_floor() FROM PUBLIC;
CREATE OR REPLACE TRIGGER conversation_read_floor AFTER UPDATE OF retention_days ON public.settings
 FOR EACH ROW EXECUTE FUNCTION public.advance_conversation_read_floor();

CREATE OR REPLACE FUNCTION public.conversation_retained_after() RETURNS timestamptz
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET plan_cache_mode=auto SET jit=off AS $retained$
DECLARE tenant uuid:=nullif(current_setting('milvago.organization_id',true),'')::uuid;
 days integer; floor_at timestamptz;
BEGIN
 IF tenant IS NULL THEN
  RAISE EXCEPTION 'conversation read organization scope is missing' USING ERRCODE='42501';
 END IF;
 SELECT s.retention_days,f.retained_after INTO days,floor_at FROM public.settings s
 LEFT JOIN public.conversation_read_floors f ON f.organization_id=s.organization_id WHERE s.organization_id=tenant;
 IF NOT FOUND THEN
  IF EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=tenant) THEN
   RAISE EXCEPTION 'conversation retention policy is missing' USING ERRCODE='55000';
  END IF;
  RETURN 'infinity'::timestamptz;
 END IF;
 IF days IS NULL OR days NOT BETWEEN 1 AND 1095 OR (floor_at IS NOT NULL AND (NOT isfinite(floor_at) OR floor_at>statement_timestamp())) THEN
  RAISE EXCEPTION 'invalid conversation retention policy or floor' USING ERRCODE='55000';
 END IF;
 RETURN greatest(statement_timestamp()-days*interval '24 hours',floor_at);
END $retained$;
REVOKE ALL ON FUNCTION public.conversation_retained_after() FROM PUBLIC;

-- Physical retention is not authorization to reuse expired metadata. Keep the
-- policy lookup uncorrelated so one statement resolves its current tenant once.
CREATE OR REPLACE VIEW public.conversation_eligible_metadata
 WITH (security_invoker=true,security_barrier=true) AS
 SELECT e.* FROM public.shadow_event_metadata e
 WHERE e.occurred_at>=(SELECT public.conversation_retained_after())
 AND e.occurred_at<=statement_timestamp();
REVOKE ALL ON public.conversation_eligible_metadata FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_read_bounds(tenant uuid)
RETURNS TABLE(from_day timestamptz,to_day timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off ROWS 1 AS $bounds$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'conversation read organization scope mismatch' USING ERRCODE='42501';
 END IF;
 from_day:=date_trunc('day',public.conversation_retained_after(),'UTC');
 IF NOT isfinite(from_day) THEN
  RAISE EXCEPTION 'conversation read organization is unavailable' USING ERRCODE='42501';
 END IF;
 to_day:=date_trunc('day',statement_timestamp(),'UTC')+interval '24 hours';
 RETURN NEXT;
END $bounds$;
REVOKE ALL ON FUNCTION public.conversation_read_bounds(uuid) FROM PUBLIC;
