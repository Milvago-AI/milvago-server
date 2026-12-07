CREATE TABLE IF NOT EXISTS public.readmodel_conversation_raw (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,source text NOT NULL CHECK(source='browser'),tool text NOT NULL,
 provider text NOT NULL CHECK(provider IN ('chatgpt.com','chat.openai.com')),
 initial_key text NOT NULL CHECK(initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'),
 normalized_key text,first_at timestamptz,head_count bigint NOT NULL DEFAULT 0,
 message_head_count bigint NOT NULL DEFAULT 0,staged_generation bigint CHECK(staged_generation>0),
 PRIMARY KEY(organization_id,device_id,source,tool,provider,initial_key),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK(head_count>=0 AND message_head_count BETWEEN 0 AND head_count),
 CHECK((head_count=0 AND first_at IS NULL AND normalized_key IS NULL AND staged_generation IS NOT NULL)
  OR (head_count>0 AND first_at IS NOT NULL AND isfinite(first_at) AND normalized_key IS NOT NULL
   AND (normalized_key LIKE 'conv:%' OR normalized_key LIKE 'corr:%' OR normalized_key LIKE 'event:%')))
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_raw_members
 ON public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,normalized_key,first_at,initial_key)
 INCLUDE(head_count,message_head_count) WHERE staged_generation IS NULL AND head_count>0;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,source text NOT NULL CHECK(source='browser'),tool text NOT NULL,
 provider text NOT NULL CHECK(provider IN ('chatgpt.com','chat.openai.com')),
 initial_key text NOT NULL CHECK(initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'),
 first_at timestamptz,raw_count bigint NOT NULL DEFAULT 0,message_raw_count bigint NOT NULL DEFAULT 0,
 staged_generation bigint CHECK(staged_generation>0),
 PRIMARY KEY(organization_id,device_id,source,tool,provider,initial_key),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE,
 CHECK(raw_count>=0 AND message_raw_count BETWEEN 0 AND raw_count),
 CHECK((raw_count=0 AND first_at IS NULL AND staged_generation IS NOT NULL)
  OR (raw_count>0 AND first_at IS NOT NULL AND isfinite(first_at)))
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_global_order
 ON public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,first_at,initial_key)
 INCLUDE(raw_count,message_raw_count) WHERE staged_generation IS NULL AND message_raw_count>0;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_raw_stage (
 organization_id uuid NOT NULL,device_id uuid NOT NULL,
 source text NOT NULL CHECK(source='browser'),tool text NOT NULL,
 provider text NOT NULL CHECK(provider IN ('chatgpt.com','chat.openai.com')),
 initial_key text NOT NULL CHECK(initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'),
 generation bigint NOT NULL CHECK(generation>0),side smallint NOT NULL CHECK(side IN (0,1)),
 normalized_key text,first_at timestamptz,head_count bigint NOT NULL,message_head_count bigint NOT NULL,
 PRIMARY KEY(organization_id,device_id,source,tool,provider,initial_key,generation,side),
 FOREIGN KEY(organization_id,device_id,source,tool,provider,initial_key)
  REFERENCES public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key) ON DELETE CASCADE,
 CHECK(head_count>=0 AND message_head_count BETWEEN 0 AND head_count),
 CHECK((head_count=0 AND first_at IS NULL AND normalized_key IS NULL)
  OR (head_count>0 AND first_at IS NOT NULL AND isfinite(first_at) AND normalized_key IS NOT NULL
   AND (normalized_key LIKE 'conv:%' OR normalized_key LIKE 'corr:%' OR normalized_key LIKE 'event:%')))
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_raw_stage_members
 ON public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,generation,side,normalized_key,first_at,initial_key)
 INCLUDE(head_count,message_head_count) WHERE head_count>0;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global_stage (
 organization_id uuid NOT NULL,device_id uuid NOT NULL,
 source text NOT NULL CHECK(source='browser'),tool text NOT NULL,
 provider text NOT NULL CHECK(provider IN ('chatgpt.com','chat.openai.com')),
 initial_key text NOT NULL CHECK(initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'),
 generation bigint NOT NULL CHECK(generation>0),side smallint NOT NULL CHECK(side IN (0,1)),
 first_at timestamptz,raw_count bigint NOT NULL,message_raw_count bigint NOT NULL,
 PRIMARY KEY(organization_id,device_id,source,tool,provider,initial_key,generation,side),
 FOREIGN KEY(organization_id,device_id,source,tool,provider,initial_key)
  REFERENCES public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key) ON DELETE CASCADE,
 CHECK(raw_count>=0 AND message_raw_count BETWEEN 0 AND raw_count),
 CHECK((raw_count=0 AND first_at IS NULL) OR (raw_count>0 AND first_at IS NOT NULL AND isfinite(first_at)))
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_conversation_global_stage_order
 ON public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,generation,side,first_at,initial_key)
 INCLUDE(raw_count,message_raw_count) WHERE message_raw_count>0;

CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global_epoch (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 generation bigint NOT NULL CHECK(generation>0),
 phase text NOT NULL CHECK(phase IN ('idle','preparing','committed')),
 retiring_day timestamptz,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(updated_at)),
 CHECK((phase='idle' AND retiring_day IS NULL) OR
  (phase<>'idle' AND retiring_day IS NOT NULL AND isfinite(retiring_day) AND retiring_day=date_trunc('day',retiring_day,'UTC')))
);
CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global_coverage (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 covered_from timestamptz NOT NULL,covered_to timestamptz NOT NULL,
 enumeration text NOT NULL CHECK(enumeration='device_hours_v3'),
 CHECK(isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to
  AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC'))
);
CREATE TABLE IF NOT EXISTS public.readmodel_conversation_global_bootstrap (
 organization_id uuid PRIMARY KEY REFERENCES public.organizations ON DELETE CASCADE,
 covered_from timestamptz NOT NULL,covered_to timestamptz NOT NULL,
 barrier_at timestamptz NOT NULL CHECK(isfinite(barrier_at)),
 CHECK(isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to
  AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC'))
);

DO $security$
DECLARE relation_name text;part text;n integer;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['readmodel_conversation_raw','readmodel_conversation_global',
  'readmodel_conversation_raw_stage','readmodel_conversation_global_stage',
  'readmodel_conversation_global_epoch','readmodel_conversation_global_coverage','readmodel_conversation_global_bootstrap'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation_name);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation_name);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation_name);
  IF relation_name IN ('readmodel_conversation_raw','readmodel_conversation_global','readmodel_conversation_raw_stage','readmodel_conversation_global_stage') THEN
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

-- A lost raw minimum needs an indexed seek, not a walk over every other thread
-- in the device's retained history. first_at bounds also select retiring days.
CREATE INDEX IF NOT EXISTS readmodel_conversation_starts_key_time
 ON public.readmodel_conversation_starts(organization_id,device_id,source,tool,provider,initial_key,first_at,bucket_start)
 INCLUDE(has_messages);

-- Cleanup seeks only staged roots; scanning the retained ordinary scope would
-- repeat unbounded work as the last staged keys are folded.
CREATE INDEX IF NOT EXISTS readmodel_conversation_raw_cleanup
 ON public.readmodel_conversation_raw(organization_id,staged_generation,device_id,source,tool,provider,initial_key)
 WHERE staged_generation IS NOT NULL;
CREATE INDEX IF NOT EXISTS readmodel_conversation_global_cleanup
 ON public.readmodel_conversation_global(organization_id,staged_generation,device_id,source,tool,provider,initial_key)
 WHERE staged_generation IS NOT NULL;

CREATE INDEX IF NOT EXISTS readmodel_work_conversation_age
 ON public.readmodel_work(organization_id,queued_at,device_id,bucket_start)
 WHERE family='shadow' AND device_scoped AND (dirty_models&2)=2;
