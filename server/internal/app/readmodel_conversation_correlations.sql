CREATE TABLE IF NOT EXISTS public.readmodel_conversation_correlations (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 source text NOT NULL,
 tool text NOT NULL,
 provider text NOT NULL,
 correlation_id text NOT NULL CHECK(correlation_id<>''),
 conversation_id text NOT NULL CHECK(conversation_id<>''),
 PRIMARY KEY(organization_id,device_id,bucket_start,source,tool,provider,correlation_id),
 CONSTRAINT readmodel_conversation_correlations_device_fkey FOREIGN KEY(organization_id,device_id)
 REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_correlations_lookup
 ON public.readmodel_conversation_correlations(organization_id,device_id,source,tool,provider,correlation_id,bucket_start)
 INCLUDE(conversation_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_correlations_expiry
 ON public.readmodel_conversation_correlations(organization_id,bucket_start,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_correlations_minimum
 ON public.readmodel_conversation_correlations(organization_id,device_id,source,tool,provider,correlation_id,conversation_id,bucket_start);
ALTER TABLE public.readmodel_conversation_correlations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_conversation_correlations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_conversation_correlations;
CREATE POLICY tenant ON public.readmodel_conversation_correlations
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_conversation_correlations FROM PUBLIC;
DO $partitions$
DECLARE n integer; part text;
BEGIN
 FOR n IN 0..15 LOOP
  part:='readmodel_conversation_correlations_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.readmodel_conversation_correlations FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
 END LOOP;
END $partitions$;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 covered_from timestamptz NOT NULL,
 covered_to timestamptz NOT NULL,
 certified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to
  AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC'))
);
ALTER TABLE public.readmodel_conversation_coverage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_conversation_coverage FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_conversation_coverage;
CREATE POLICY tenant ON public.readmodel_conversation_coverage
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_conversation_coverage FROM PUBLIC;
