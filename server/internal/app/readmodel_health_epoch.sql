CREATE TABLE IF NOT EXISTS public.health_provider_epochs (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 generation bigint NOT NULL CHECK(generation>0),
 window_hours integer NOT NULL CHECK(window_hours BETWEEN 1 AND 168),
 data_days integer NOT NULL CHECK(data_days BETWEEN 1 AND 1095),
 business_floor timestamptz CHECK(isfinite(business_floor)),
 phase text NOT NULL CHECK(phase IN ('building','ready')),
 barrier_at timestamptz NOT NULL CHECK(isfinite(barrier_at)),
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 CHECK(business_floor IS NULL OR business_floor<=updated_at)
);
ALTER TABLE public.health_provider_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_provider_epochs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.health_provider_epochs;
CREATE POLICY tenant ON public.health_provider_epochs
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.health_provider_epochs FROM PUBLIC;

-- Serialize a tenant's future aggregate deltas before acquiring device/hour
-- locks. The epoch describes a fixed policy, not a cutoff that moves each second.
CREATE OR REPLACE FUNCTION public.prepare_health_provider_epoch(tenant uuid,expected_hours integer)
RETURNS TABLE(generation bigint,changed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' ROWS 1 AS $epoch$
DECLARE data jsonb; hours_value jsonb; hours integer; days integer; floor_at timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health cache organization unavailable'; END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('milvago/health-cache/'||tenant::text,0)) THEN
  RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='health cache publisher is busy';
 END IF;
 SELECT p.configuration INTO STRICT data FROM public.readmodel_health_privacy_level(tenant) p;
 hours_value:=coalesce(nullif(data->'health_window_hours','null'::jsonb),'24'::jsonb);
 IF (CASE WHEN jsonb_typeof(hours_value)='number' AND hours_value::text ~ '^[0-9]{1,3}$'
 THEN hours_value::text::integer NOT BETWEEN 1 AND 168 ELSE true END) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health cache observation window';
 END IF;
 hours:=hours_value::text::integer;
 IF expected_hours<>hours THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health cache policy changed before publication';
 END IF;
 SELECT s.retention_days,f.retained_after INTO STRICT days,floor_at FROM public.settings s
 LEFT JOIN public.conversation_read_floors f ON f.organization_id=s.organization_id WHERE s.organization_id=tenant;
 IF days NOT BETWEEN 1 AND 1095 OR (floor_at IS NOT NULL AND (NOT isfinite(floor_at) OR floor_at>statement_timestamp())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='invalid health cache retention policy';
 END IF;
 INSERT INTO public.health_provider_epochs AS e(organization_id,generation,window_hours,data_days,business_floor,phase,barrier_at,updated_at)
 VALUES(tenant,1,hours,days,floor_at,'building',statement_timestamp(),statement_timestamp())
 ON CONFLICT(organization_id) DO UPDATE SET generation=e.generation+1,window_hours=excluded.window_hours,
 data_days=excluded.data_days,business_floor=excluded.business_floor,phase='building',barrier_at=excluded.barrier_at,updated_at=excluded.updated_at
 WHERE e.window_hours<>excluded.window_hours OR e.data_days<>excluded.data_days OR e.business_floor IS DISTINCT FROM excluded.business_floor
 RETURNING e.generation INTO generation;
 changed:=FOUND;
 IF NOT changed THEN SELECT e.generation INTO STRICT generation FROM public.health_provider_epochs e WHERE e.organization_id=tenant; END IF;
 RETURN NEXT;
END $epoch$;
REVOKE ALL ON FUNCTION public.prepare_health_provider_epoch(uuid,integer) FROM PUBLIC;
