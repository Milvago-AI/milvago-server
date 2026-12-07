CREATE TABLE IF NOT EXISTS public.readmodel_presence_buckets (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(bucket_start=date_trunc('hour',bucket_start,'UTC')),
 retention_days integer NOT NULL CHECK(retention_days BETWEEN 1 AND 1095),
 built_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 source_events bigint NOT NULL CHECK(source_events>=0),
 PRIMARY KEY(organization_id,device_id,bucket_start),
 CONSTRAINT readmodel_presence_buckets_device_fkey FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_buckets_expiry
 ON public.readmodel_presence_buckets(organization_id,valid_until,device_id,bucket_start);
CREATE INDEX IF NOT EXISTS readmodel_presence_buckets_policy
 ON public.readmodel_presence_buckets(organization_id,retention_days,device_id,bucket_start);
CREATE INDEX IF NOT EXISTS readmodel_presence_buckets_horizon
 ON public.readmodel_presence_buckets(organization_id,bucket_start,device_id);

-- No account key, collaborator, hostname or message text is copied here.
CREATE TABLE IF NOT EXISTS public.readmodel_presence_hours (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL,
 visits bigint NOT NULL CHECK(visits>0),
 blocked bigint NOT NULL CHECK(blocked BETWEEN 0 AND visits),
 first_seen timestamptz NOT NULL,
 last_seen timestamptz NOT NULL CHECK(last_seen>=first_seen),
 PRIMARY KEY(organization_id,device_id,bucket_start,provider),
 CONSTRAINT readmodel_presence_hours_bucket_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_hours_provider
 ON public.readmodel_presence_hours(organization_id,provider,bucket_start,device_id)
 INCLUDE(visits,blocked,first_seen,last_seen);

CREATE TABLE IF NOT EXISTS public.readmodel_presence_day_buckets (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(bucket_start=date_trunc('day',bucket_start,'UTC')),
 retention_days integer NOT NULL CHECK(retention_days BETWEEN 1 AND 1095),
 built_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 source_events bigint NOT NULL CHECK(source_events>=0),
 PRIMARY KEY(organization_id,device_id,bucket_start),
 CONSTRAINT readmodel_presence_day_buckets_device_fkey FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_day_buckets_horizon
 ON public.readmodel_presence_day_buckets(organization_id,bucket_start,device_id);
CREATE TABLE IF NOT EXISTS public.readmodel_presence_days (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL,
 visits bigint NOT NULL CHECK(visits>0),
 blocked bigint NOT NULL CHECK(blocked BETWEEN 0 AND visits),
 first_seen timestamptz NOT NULL,
 last_seen timestamptz NOT NULL CHECK(last_seen>=first_seen),
 PRIMARY KEY(organization_id,device_id,bucket_start,provider),
 CONSTRAINT readmodel_presence_days_bucket_fkey FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_presence_day_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_presence_days_provider
 ON public.readmodel_presence_days(organization_id,provider,bucket_start,device_id)
 INCLUDE(visits,blocked,first_seen,last_seen);

DO $models$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_presence_buckets','readmodel_presence_hours','readmodel_presence_day_buckets','readmodel_presence_days'] LOOP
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
END $models$;

CREATE TABLE IF NOT EXISTS public.readmodel_backfills (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 model text NOT NULL CHECK(model IN ('presence_v1','presence_v2','conversation_corr_v1')),
 day date NOT NULL,
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 event_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 cursor_set boolean NOT NULL DEFAULT false,
 enumeration text NOT NULL DEFAULT 'events_v1' CHECK(enumeration IN ('events_v1','device_hours_v1','device_hours_v2')),
 completed boolean NOT NULL DEFAULT false,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(organization_id,model,day)
);
ALTER TABLE public.readmodel_backfills ADD COLUMN IF NOT EXISTS enumeration text NOT NULL DEFAULT 'events_v1' CHECK(enumeration IN ('events_v1','device_hours_v1','device_hours_v2'));
DO $coverage$
DECLARE definition text;
BEGIN
 SELECT pg_get_constraintdef(c.oid) INTO definition FROM pg_constraint c
 WHERE c.conrelid='public.readmodel_backfills'::regclass AND c.conname='readmodel_backfills_model_check' AND c.contype='c';
 IF definition IN ('CHECK ((model = ''presence_v1''::text))',
  'CHECK ((model = ANY (ARRAY[''presence_v1''::text, ''presence_v2''::text])))') THEN
  ALTER TABLE public.readmodel_backfills DROP CONSTRAINT readmodel_backfills_model_check;
  ALTER TABLE public.readmodel_backfills ADD CONSTRAINT readmodel_backfills_model_check CHECK(model IN ('presence_v1','presence_v2','conversation_corr_v1'));
 ELSIF definition IS DISTINCT FROM 'CHECK ((model = ANY (ARRAY[''presence_v1''::text, ''presence_v2''::text, ''conversation_corr_v1''::text])))'
 AND definition IS DISTINCT FROM 'CHECK ((model = ANY (ARRAY[''presence_v1''::text, ''presence_v2''::text, ''conversation_corr_v1''::text, ''conversation_global_v3''::text])))' THEN
  RAISE EXCEPTION 'incompatible readmodel coverage version constraint';
 END IF;
 SELECT pg_get_constraintdef(c.oid) INTO definition FROM pg_constraint c
 WHERE c.conrelid='public.readmodel_backfills'::regclass AND c.conname='readmodel_backfills_enumeration_check' AND c.contype='c';
 IF definition='CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text])))' THEN
  ALTER TABLE public.readmodel_backfills DROP CONSTRAINT readmodel_backfills_enumeration_check;
  ALTER TABLE public.readmodel_backfills ADD CONSTRAINT readmodel_backfills_enumeration_check CHECK(enumeration IN ('events_v1','device_hours_v1','device_hours_v2'));
 ELSIF definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text])))'
 AND definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text])))' AND definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text, ''device_hours_routes_v1''::text])))' THEN
  RAISE EXCEPTION 'incompatible readmodel cursor enumeration constraint';
 END IF;
END $coverage$;
ALTER TABLE public.readmodel_backfills ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_backfills FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_backfills;
CREATE POLICY tenant ON public.readmodel_backfills
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_backfills FROM PUBLIC;
