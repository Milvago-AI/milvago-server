CREATE TABLE IF NOT EXISTS public.identity_binding_bootstrap (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 device_id uuid NOT NULL,
 cursor_set boolean NOT NULL,
 complete boolean NOT NULL,
 identity_days integer NOT NULL CHECK(identity_days BETWEEN 7 AND 1095),
 started_at timestamptz NOT NULL CHECK(isfinite(started_at)),
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at))
);
ALTER TABLE public.identity_binding_bootstrap ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_binding_bootstrap FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_binding_bootstrap;
CREATE POLICY tenant ON public.identity_binding_bootstrap
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_binding_bootstrap FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.seed_identity_binding_bootstrap() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $seed$
DECLARE previous_scope text:=current_setting('milvago.organization_id',true);
BEGIN
 PERFORM set_config('milvago.organization_id',NEW.id::text,true);
 INSERT INTO public.identity_binding_bootstrap(organization_id,device_id,cursor_set,complete,identity_days,started_at,updated_at)
 VALUES(NEW.id,'00000000-0000-0000-0000-000000000000',false,true,90,clock_timestamp(),clock_timestamp());
 PERFORM set_config('milvago.organization_id',coalesce(previous_scope,''),true);
 RETURN NEW;
EXCEPTION WHEN OTHERS THEN
 PERFORM set_config('milvago.organization_id',coalesce(previous_scope,''),true);
 RAISE;
END $seed$;
REVOKE ALL ON FUNCTION public.seed_identity_binding_bootstrap() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.fence_identity_binding_bootstrap() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $fence$
DECLARE tenant uuid; ready boolean;
BEGIN
 -- Checked ingestion runs as its owner; its independent session principal
 -- must still obey the migration fence before any source write can commit.
 IF session_user::regrole=(SELECT relowner FROM pg_class WHERE oid='public.identity_binding_bootstrap'::regclass) THEN
  IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND OLD.organization_id IS DISTINCT FROM NEW.organization_id THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity bootstrap organization cannot change';
 END IF;
 IF TG_OP='DELETE' THEN tenant:=OLD.organization_id; ELSE tenant:=NEW.organization_id; END IF;
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity bootstrap organization scope mismatch';
 END IF;
 SELECT complete INTO ready FROM public.identity_binding_bootstrap WHERE organization_id=tenant;
 IF ready IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding bootstrap is incomplete';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END $fence$;
REVOKE ALL ON FUNCTION public.fence_identity_binding_bootstrap() FROM PUBLIC;

CREATE OR REPLACE TRIGGER seed_identity_binding_bootstrap AFTER INSERT ON public.organizations
 FOR EACH ROW EXECUTE FUNCTION public.seed_identity_binding_bootstrap();
CREATE OR REPLACE TRIGGER identity_binding_bootstrap_fence BEFORE INSERT OR UPDATE OR DELETE ON public.device_collaborators
 FOR EACH ROW EXECUTE FUNCTION public.fence_identity_binding_bootstrap();
CREATE OR REPLACE TRIGGER identity_binding_bootstrap_fence BEFORE INSERT OR UPDATE OR DELETE ON public.shadow_events
 FOR EACH ROW EXECUTE FUNCTION public.fence_identity_binding_bootstrap();
