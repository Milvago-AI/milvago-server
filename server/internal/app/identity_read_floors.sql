CREATE TABLE IF NOT EXISTS public.identity_read_floors (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations(id) ON DELETE CASCADE,
 retained_after timestamptz NOT NULL CHECK(isfinite(retained_after)),
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 CHECK(retained_after<=updated_at)
);
ALTER TABLE public.identity_read_floors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identity_read_floors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.identity_read_floors;
CREATE POLICY tenant ON public.identity_read_floors
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.identity_read_floors FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.advance_identity_read_floor() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $advance$
DECLARE old_days integer; new_days integer; old_value text; new_value text;
 tenant uuid:=OLD.organization_id; next_config jsonb;
BEGIN
 IF TG_OP='UPDATE' AND NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity retention organization changed';
 END IF;
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant) THEN RETURN OLD; END IF;
 next_config:=CASE WHEN TG_OP='DELETE' THEN '{}'::jsonb ELSE NEW.configuration END;
 PERFORM public.require_identity_binding_context(tenant);
 IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='advisory'
 AND l.mode='ExclusiveLock' AND l.objsubid=1
 AND l.classid=((hashtextextended('milvago-barrier:'||tenant::text,0)>>32)&4294967295)::oid
 AND l.objid=(hashtextextended('milvago-barrier:'||tenant::text,0)&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity retention requires its exclusive privacy guard';
 END IF;
 -- Hierarchical propagation must be installed before these mutations can run.
 IF EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant AND parent_id IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.organizations WHERE parent_id=tenant) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention hierarchy is not ready';
 END IF;
 old_value:=coalesce(OLD.configuration->>'identity_link_days','90');
 new_value:=coalesce(next_config->>'identity_link_days','90');
 IF jsonb_typeof(OLD.configuration)<>'object' OR jsonb_typeof(next_config)<>'object'
 OR coalesce(jsonb_typeof(OLD.configuration->'identity_link_days'),'null') NOT IN('null','number')
 OR coalesce(jsonb_typeof(next_config->'identity_link_days'),'null') NOT IN('null','number')
 OR old_value!~'^[0-9]{1,4}$' OR new_value!~'^[0-9]{1,4}$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity retention policy';
 END IF;
 old_days:=old_value::integer;new_days:=new_value::integer;
 IF old_days NOT BETWEEN 7 AND 1095 OR new_days NOT BETWEEN 7 AND 1095 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity retention horizon';
 END IF;
 INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at)
 VALUES(tenant,statement_timestamp()-least(old_days,new_days)*interval '24 hours',statement_timestamp())
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=greatest(identity_read_floors.retained_after,excluded.retained_after),
 updated_at=greatest(identity_read_floors.updated_at,excluded.updated_at);
 RETURN NEW;
END $advance$;
REVOKE ALL ON FUNCTION public.advance_identity_read_floor() FROM PUBLIC;
CREATE OR REPLACE TRIGGER identity_read_floor AFTER UPDATE OF configuration OR DELETE ON public.privacy_settings
 FOR EACH ROW EXECUTE FUNCTION public.advance_identity_read_floor();

CREATE OR REPLACE FUNCTION public.identity_retained_after(tenant uuid) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $floor$
DECLARE raw jsonb; value text; days integer; floor_at timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.privacy_settings'::regclass AND tgname='identity_read_floor'
 AND tgfoid='public.advance_identity_read_floor()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=25
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=1
 AND tgattr[0]=(SELECT attnum FROM pg_attribute WHERE attrelid='public.privacy_settings'::regclass AND attname='configuration')) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention trigger is unavailable';
 END IF;
 IF EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant AND parent_id IS NOT NULL) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention hierarchy is not ready';
 END IF;
 SELECT coalesce(p.configuration,'{}'::jsonb),f.retained_after INTO raw,floor_at
 FROM public.organizations o LEFT JOIN public.privacy_settings p ON p.organization_id=o.id
 LEFT JOIN public.identity_read_floors f ON f.organization_id=o.id WHERE o.id=tenant;
 value:=coalesce(raw->>'identity_link_days','90');
 IF NOT FOUND OR jsonb_typeof(raw)<>'object' OR coalesce(jsonb_typeof(raw->'identity_link_days'),'null') NOT IN('null','number')
 OR value!~'^[0-9]{1,4}$' THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention policy is unavailable';
 END IF;
 days:=value::integer;
 IF days NOT BETWEEN 7 AND 1095 OR (floor_at IS NOT NULL AND (NOT isfinite(floor_at) OR floor_at>statement_timestamp())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention floor is unavailable';
 END IF;
 RETURN greatest(statement_timestamp()-days*interval '24 hours',floor_at);
END $floor$;
REVOKE ALL ON FUNCTION public.identity_retained_after(uuid) FROM PUBLIC;
