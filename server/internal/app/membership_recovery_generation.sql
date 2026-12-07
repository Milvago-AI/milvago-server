-- Only the human membership table is backfilled here, never retained telemetry.
-- The installer holds the application fence during the schema transaction.
ALTER TABLE public.memberships ADD COLUMN IF NOT EXISTS recovery_generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid();

DO $contract$
DECLARE previous_path pg_catalog.text := pg_catalog.current_setting('search_path');
BEGIN
 PERFORM pg_catalog.set_config('search_path','pg_catalog,public',true);
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
  JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
  WHERE c.oid='public.memberships'::regclass AND c.relkind='r'
   AND c.relpersistence='p' AND c.relowner=current_user::regrole
   AND c.relrowsecurity AND c.relforcerowsecurity
   AND a.attname='recovery_generation' AND a.atttypid='uuid'::regtype
   AND a.attnotnull AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity=''
   AND pg_catalog.pg_get_expr(d.adbin,d.adrelid) IN ('gen_random_uuid()','pg_catalog.gen_random_uuid()')
 ) THEN
  RAISE EXCEPTION 'membership recovery identity has an incompatible storage contract' USING ERRCODE='55000';
 END IF;
 PERFORM pg_catalog.set_config('search_path',previous_path,true);
END $contract$;

CREATE OR REPLACE FUNCTION public.protect_membership_recovery_generation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $function$
BEGIN
 IF TG_OP='INSERT' THEN
  -- Ignore any client-supplied generation, including one from a removed row.
  NEW.recovery_generation := pg_catalog.gen_random_uuid();
 ELSIF ROW(NEW.organization_id,NEW.user_id,NEW.recovery_generation)
  IS DISTINCT FROM ROW(OLD.organization_id,OLD.user_id,OLD.recovery_generation) THEN
  RAISE EXCEPTION 'membership recovery identity is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION public.protect_membership_recovery_generation() FROM PUBLIC;
CREATE OR REPLACE TRIGGER membership_recovery_generation BEFORE INSERT OR UPDATE ON public.memberships
 FOR EACH ROW EXECUTE FUNCTION public.protect_membership_recovery_generation();
ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation;
