-- Private hourly routing avoids materializing every message before pagination.
CREATE TABLE IF NOT EXISTS public.readmodel_conversation_routes (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,bucket_start timestamptz NOT NULL,
 source text NOT NULL CHECK(source IN ('browser','native')),
 tool text NOT NULL CHECK(octet_length(tool)<=800),
 provider text NOT NULL CHECK(octet_length(provider)<=800),
 conversation_id text NOT NULL CHECK(conversation_id<>'' AND octet_length(conversation_id)<=800),
 first_at timestamptz NOT NULL,last_at timestamptz NOT NULL,has_messages boolean NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start,source,tool,provider,conversation_id),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK(octet_length(tool)+octet_length(provider)+octet_length(conversation_id)<=1600),
 CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 CHECK(isfinite(first_at) AND isfinite(last_at) AND first_at>=bucket_start AND last_at>=first_at AND last_at<bucket_start+interval '1 hour')
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_routes_period ON public.readmodel_conversation_routes
 (organization_id,bucket_start,device_id) INCLUDE(source,tool,provider,conversation_id,first_at,last_at,has_messages);
CREATE INDEX IF NOT EXISTS readmodel_conversation_routes_latest ON public.readmodel_conversation_routes
 (organization_id,device_id,conversation_id,last_at,bucket_start) INCLUDE(source,tool,provider,has_messages);
CREATE INDEX IF NOT EXISTS readmodel_conversation_routes_messages ON public.readmodel_conversation_routes
 (organization_id,device_id,conversation_id,last_at,bucket_start) INCLUDE(source,tool,provider) WHERE has_messages;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_route_hours (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,bucket_start timestamptz NOT NULL,
 first_at timestamptz,last_at timestamptz,unsafe boolean NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 CHECK((first_at IS NULL AND last_at IS NULL AND NOT unsafe) OR
  (first_at IS NOT NULL AND last_at IS NOT NULL AND isfinite(first_at) AND isfinite(last_at)
   AND first_at>=bucket_start AND last_at>=first_at AND last_at<bucket_start+interval '1 hour'))
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_route_hours_period ON public.readmodel_conversation_route_hours
 (organization_id,bucket_start,device_id) INCLUDE(first_at,last_at,unsafe);
CREATE INDEX IF NOT EXISTS readmodel_conversation_route_hours_unsafe ON public.readmodel_conversation_route_hours
 (organization_id,bucket_start,device_id) INCLUDE(first_at,last_at) WHERE unsafe;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_routes_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 covered_from timestamptz NOT NULL,covered_to timestamptz NOT NULL,
 CHECK(isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to
  AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC'))
);
DO $security$
DECLARE relation_name text;part text;n integer;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['readmodel_conversation_routes','readmodel_conversation_route_hours','readmodel_conversation_routes_coverage'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation_name);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation_name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation_name);
  IF relation_name<>'readmodel_conversation_routes_coverage' THEN
   FOR n IN 0..15 LOOP
    part:=relation_name||'_h'||lpad(n::text,2,'0');
    EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation_name,n);
    EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
    EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
    EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
   END LOOP;
  END IF;
 END LOOP;
END $security$;

-- The cursor shape is unchanged; its generation now also certifies routing.
DO $route_coverage$
DECLARE definition text;
BEGIN
 SELECT pg_get_constraintdef(c.oid) INTO definition FROM pg_constraint c
 WHERE c.conrelid='public.readmodel_backfills'::regclass AND c.conname='readmodel_backfills_enumeration_check' AND c.contype='c';
 IF definition IN ('CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text])))',
 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text])))') THEN
  ALTER TABLE public.readmodel_backfills DROP CONSTRAINT readmodel_backfills_enumeration_check;
  ALTER TABLE public.readmodel_backfills ADD CONSTRAINT readmodel_backfills_enumeration_check
   CHECK(enumeration IN ('events_v1','device_hours_v1','device_hours_v2','device_hours_v3','device_hours_routes_v1'));
 ELSIF definition IS DISTINCT FROM 'CHECK ((enumeration = ANY (ARRAY[''events_v1''::text, ''device_hours_v1''::text, ''device_hours_v2''::text, ''device_hours_v3''::text, ''device_hours_routes_v1''::text])))' THEN
  RAISE EXCEPTION 'incompatible routing cursor enumeration constraint';
 END IF;
END $route_coverage$;
