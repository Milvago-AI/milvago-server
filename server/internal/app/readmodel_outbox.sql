CREATE TABLE IF NOT EXISTS public.readmodel_work (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 device_scoped boolean NOT NULL,
 family text NOT NULL CHECK(family IN ('shadow','legacy','health','discovery','dlp','content','audit')),
 bucket_start timestamptz NOT NULL CHECK(bucket_start=date_trunc('hour',bucket_start,'UTC')),
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 16),
 PRIMARY KEY(organization_id,device_id,device_scoped,family,bucket_start),
 CHECK(device_scoped OR device_id='00000000-0000-0000-0000-000000000000'::uuid)
) PARTITION BY HASH(organization_id,device_id);
-- Existing and explicitly enqueued backfill/repair markers rebuild both models.
-- Source triggers narrow only the models whose inputs they actually change.
ALTER TABLE public.readmodel_work ADD COLUMN IF NOT EXISTS dirty_models smallint NOT NULL DEFAULT 3 CHECK(dirty_models BETWEEN 0 AND 3);
ALTER TABLE public.readmodel_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.readmodel_work FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.readmodel_work;
CREATE POLICY tenant ON public.readmodel_work
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.readmodel_work FROM PUBLIC;
CREATE INDEX IF NOT EXISTS readmodel_work_due ON public.readmodel_work(organization_id,available_at,queued_at,device_id,device_scoped,family,bucket_start);
CREATE INDEX IF NOT EXISTS readmodel_work_window ON public.readmodel_work(organization_id,family,bucket_start,device_scoped,device_id);
DO $partitions$
DECLARE n integer; part text;
BEGIN
 FOR n IN 0..15 LOOP
  part:='readmodel_work_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.readmodel_work FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
 END LOOP;
END $partitions$;

-- A dirty bucket is durable, but several changes need only one reconstruction.
-- DO UPDATE locks an existing marker even when its model bits need no update. A plain
-- DO NOTHING would let a producer commit a new fact after a worker's snapshot
-- without leaving fresh work. Keep this lock until the source transaction ends;
-- the worker keeps its own lock through view publication and marker removal.
CREATE OR REPLACE FUNCTION public.queue_readmodel_change() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $queue$
DECLARE source record; mutation integer; mutations integer;
 tenant uuid; device uuid; scoped boolean; anchor timestamptz; bucket timestamptz;
 models smallint;
 previous_tenant uuid; previous_device uuid; previous_scoped boolean; previous_bucket timestamptz; previous_models smallint;
 family text:=TG_ARGV[0];
BEGIN
 IF TG_NARGS<>1 OR family IS NULL OR family NOT IN ('shadow','legacy','health','discovery','dlp','content','audit') THEN
  RAISE EXCEPTION 'unsupported projection source';
 END IF;
 mutations:=CASE WHEN TG_OP='UPDATE' THEN 2 ELSE 1 END;
 FOR mutation IN 1..mutations LOOP
  IF TG_OP='DELETE' OR (TG_OP='UPDATE' AND mutation=1) THEN source:=OLD; ELSE source:=NEW; END IF;
  tenant:=source.organization_id;
  IF family='audit' THEN device:=NULL; ELSE device:=source.device_id; END IF;
  scoped:=device IS NOT NULL;
  device:=coalesce(device,'00000000-0000-0000-0000-000000000000'::uuid);
  IF family='health' THEN anchor:=source.received_at;
  ELSIF family='content' THEN anchor:=source.event_occurred_at;
  ELSE anchor:=source.occurred_at;
  END IF;
  bucket:=date_trunc('hour',anchor,'UTC');
  models:=3;
  IF family='shadow' THEN
   models:=CASE WHEN source.detector='presence' THEN 1 ELSE 0 END
    +CASE WHEN (source.correlation_id<>'' AND source.conversation_id<>'')
     OR (source.source='browser' AND source.provider IN ('chatgpt.com','chat.openai.com')
      AND NOT(source.kind='navigation' AND source.conversation_id='' AND source.correlation_id='')) THEN 2 ELSE 0 END;
  END IF;
  -- No admitted write can recreate a fully retired bucket. DROP itself does
  -- not fire row triggers, and late cleanup must not refill its drained queue.
  IF bucket+interval '1 hour'<=statement_timestamp()-1095*interval '24 hours' THEN CONTINUE; END IF;
  -- OLD already covers a same-key NEW mutation whose inputs are a subset.
  -- A transition between models must still merge NEW's additional bits.
  IF mutation=2 AND (tenant,device,scoped,bucket) IS NOT DISTINCT FROM
    (previous_tenant,previous_device,previous_scoped,previous_bucket)
    AND (models | previous_models)=previous_models THEN CONTINUE; END IF;
  previous_tenant:=tenant; previous_device:=device; previous_scoped:=scoped; previous_bucket:=bucket; previous_models:=models;
  -- Cascading removal of a whole organization/device already removes its
  -- derived state. Do not recreate work for a parent that has just disappeared.
  IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=tenant) THEN CONTINUE; END IF;
  IF scoped AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.organization_id=tenant AND d.id=device) THEN CONTINUE; END IF;
  INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
   VALUES(tenant,device,scoped,family,bucket,models)
   ON CONFLICT ON CONSTRAINT readmodel_work_pkey
   DO UPDATE SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
   WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models);
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $queue$;
REVOKE ALL ON FUNCTION public.queue_readmodel_change() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.forget_device_readmodel_work() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $forget$
BEGIN
 DELETE FROM public.readmodel_work WHERE organization_id=OLD.organization_id AND device_scoped AND device_id=OLD.id;
 RETURN OLD;
END $forget$;
REVOKE ALL ON FUNCTION public.forget_device_readmodel_work() FROM PUBLIC;
