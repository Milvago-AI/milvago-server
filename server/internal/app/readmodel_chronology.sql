-- One start per raw conversation key/hour replaces repeated full-header walks.
-- Correlation is resolved when reading: a later retained response can attach an
-- older opening without rewriting every historical hour of that device.
CREATE TABLE IF NOT EXISTS public.readmodel_conversation_starts (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 source text NOT NULL CHECK(source='browser'),
 tool text NOT NULL,
 provider text NOT NULL CHECK(provider IN ('chatgpt.com','chat.openai.com')),
 initial_key text NOT NULL CHECK(initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'),
 first_at timestamptz NOT NULL CHECK(isfinite(first_at) AND first_at>=bucket_start AND first_at<bucket_start+interval '1 hour'),
 has_messages boolean NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start,source,tool,provider,initial_key),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_starts_scope
 ON public.readmodel_conversation_starts(organization_id,device_id,source,tool,provider,bucket_start)
 INCLUDE(initial_key,first_at,has_messages);
CREATE INDEX IF NOT EXISTS readmodel_conversation_starts_expiry
 ON public.readmodel_conversation_starts(organization_id,bucket_start,device_id);
ALTER TABLE public.readmodel_conversation_starts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_conversation_starts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_conversation_starts;
CREATE POLICY tenant ON public.readmodel_conversation_starts
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_conversation_starts FROM PUBLIC;
DO $partitions$
DECLARE n integer; part text;
BEGIN
 FOR n IN 0..15 LOOP
  part:='readmodel_conversation_starts_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.readmodel_conversation_starts FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
 END LOOP;
END $partitions$;

-- A correlation-only certificate cannot certify the new chronology model.
CREATE TABLE IF NOT EXISTS public.readmodel_chronology_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 covered_from timestamptz NOT NULL,
 covered_to timestamptz NOT NULL,
 CHECK(isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to
  AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC'))
);
ALTER TABLE public.readmodel_chronology_coverage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_chronology_coverage FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_chronology_coverage;
CREATE POLICY tenant ON public.readmodel_chronology_coverage
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_chronology_coverage FROM PUBLIC;
