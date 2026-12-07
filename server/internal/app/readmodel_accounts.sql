CREATE TABLE IF NOT EXISTS public.readmodel_presence_account_buckets (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 identity_days integer NOT NULL CHECK(identity_days BETWEEN 7 AND 1095),
 built_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start),
 CONSTRAINT readmodel_presence_account_buckets_source_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_account_buckets_expiry
 ON public.readmodel_presence_account_buckets(organization_id,valid_until,device_id,bucket_start);
CREATE INDEX IF NOT EXISTS readmodel_presence_account_buckets_policy
 ON public.readmodel_presence_account_buckets(organization_id,identity_days,device_id,bucket_start);

CREATE TABLE IF NOT EXISTS public.readmodel_presence_account_hours (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL,
 user_key text NOT NULL CHECK(user_key<>''),
 last_seen timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start,provider,user_key),
 CONSTRAINT readmodel_presence_account_hours_bucket_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_account_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_account_hours_expiry
 ON public.readmodel_presence_account_hours(organization_id,last_seen,device_id,bucket_start,provider,user_key);

CREATE TABLE IF NOT EXISTS public.readmodel_presence_account_day_buckets (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 identity_days integer NOT NULL CHECK(identity_days BETWEEN 7 AND 1095),
 built_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start),
 CONSTRAINT readmodel_presence_account_day_buckets_source_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_day_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);

CREATE TABLE IF NOT EXISTS public.readmodel_presence_account_days (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL,
 user_key text NOT NULL CHECK(user_key<>''),
 last_seen timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start,provider,user_key),
 CONSTRAINT readmodel_presence_account_days_bucket_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_account_day_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_account_days_expiry
 ON public.readmodel_presence_account_days(organization_id,last_seen,device_id,bucket_start,provider,user_key);
-- Current global reads address a bounded day range across devices. The existing
-- device-first keys and identity-expiry index serve different access paths.
CREATE INDEX IF NOT EXISTS readmodel_presence_account_day_buckets_window
 ON public.readmodel_presence_account_day_buckets(organization_id,bucket_start,device_id) INCLUDE(identity_days,valid_until);
CREATE INDEX IF NOT EXISTS readmodel_presence_account_days_window
 ON public.readmodel_presence_account_days(organization_id,bucket_start,device_id) INCLUDE(provider,user_key,last_seen);

DO $accounts$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_presence_account_buckets','readmodel_presence_account_hours','readmodel_presence_account_day_buckets','readmodel_presence_account_days'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  FOR n IN 0..15 LOOP
   part:=relation||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation,n);
   EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
   EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
   EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
  END LOOP;
 END LOOP;
END $accounts$;

-- Only owner functions may clamp private model keys. Absence preserves the
-- legacy protocol; a partially installed authority must never widen identity.
CREATE OR REPLACE FUNCTION public.effective_identity_read_cutoff(tenant uuid,requested timestamptz)
RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $cutoff$
DECLARE installed integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity cutoff organization scope mismatch';
 END IF;
 SELECT (to_regclass('public.identity_read_floors') IS NOT NULL)::integer
 +(to_regprocedure('public.identity_retained_after(uuid)') IS NOT NULL)::integer
 +(to_regprocedure('public.advance_identity_read_floor()') IS NOT NULL)::integer INTO installed;
 IF installed=0 THEN RETURN requested; END IF;
 IF installed<>3 THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity cutoff authority is incomplete';
 END IF;
 RETURN greatest(requested,public.identity_retained_after(tenant));
END $cutoff$;
REVOKE ALL ON FUNCTION public.effective_identity_read_cutoff(uuid,timestamptz) FROM PUBLIC;
