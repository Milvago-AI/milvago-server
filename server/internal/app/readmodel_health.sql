CREATE TABLE IF NOT EXISTS public.health_projection_work (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 report_id uuid NOT NULL,
 received_at timestamptz NOT NULL CHECK(isfinite(received_at)),
 bucket_start timestamptz NOT NULL CHECK(bucket_start=date_trunc('hour',received_at,'UTC')),
 queued_at timestamptz NOT NULL CHECK(isfinite(queued_at)),
 PRIMARY KEY(organization_id,device_id,report_id,received_at),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
);
ALTER TABLE public.health_projection_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_projection_work FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.health_projection_work;
CREATE POLICY tenant ON public.health_projection_work
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.health_projection_work FROM PUBLIC;
CREATE INDEX IF NOT EXISTS health_projection_work_bucket
 ON public.health_projection_work(organization_id,device_id,bucket_start,received_at,report_id);
CREATE INDEX IF NOT EXISTS health_projection_work_retirement
 ON public.health_projection_work(organization_id,bucket_start,device_id,received_at,report_id);

-- Retained old facts still require cleanup even beyond the admission horizon.
-- Unlike admission, invalidation must never silently discard a physical key.
CREATE OR REPLACE FUNCTION public.queue_health_projection_hour() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $hour$
DECLARE source record; mutation integer; mutations integer;
BEGIN
 mutations:=CASE WHEN TG_OP='UPDATE' THEN 2 ELSE 1 END;
 FOR mutation IN 1..mutations LOOP
  IF TG_OP='DELETE' OR (TG_OP='UPDATE' AND mutation=1) THEN source:=OLD; ELSE source:=NEW; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.devices WHERE organization_id=source.organization_id AND id=source.device_id) THEN CONTINUE; END IF;
  INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
  VALUES(source.organization_id,source.device_id,true,'health',date_trunc('hour',source.received_at,'UTC'),3)
  ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
  WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models);
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END $hour$;
REVOKE ALL ON FUNCTION public.queue_health_projection_hour() FROM PUBLIC;

-- A report is immutable, but DELETE must still invalidate its old projection.
-- Keep only its opaque locator; a retired/missing source is valid cleanup work.
CREATE OR REPLACE FUNCTION public.queue_health_projection_report() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $queue$
DECLARE source record; mutation integer; mutations integer;
BEGIN
 mutations:=CASE WHEN TG_OP='UPDATE' THEN 2 ELSE 1 END;
 FOR mutation IN 1..mutations LOOP
  IF TG_OP='DELETE' OR (TG_OP='UPDATE' AND mutation=1) THEN source:=OLD; ELSE source:=NEW; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.devices WHERE organization_id=source.organization_id AND id=source.device_id) THEN CONTINUE; END IF;
  INSERT INTO public.health_projection_work(organization_id,device_id,report_id,received_at,bucket_start,queued_at)
  VALUES(source.organization_id,source.device_id,source.id,source.received_at,date_trunc('hour',source.received_at,'UTC'),clock_timestamp())
  ON CONFLICT DO NOTHING;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END $queue$;
REVOKE ALL ON FUNCTION public.queue_health_projection_report() FROM PUBLIC;

-- Preserve the single-hour ABI while every caller uses the same checked engine.
CREATE OR REPLACE FUNCTION public.publish_health_projection_reports(tenant uuid,device uuid,bucket timestamptz,maximum integer)
RETURNS TABLE(reports integer,candidates bigint,complete boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET timezone='UTC' ROWS 1 AS $publish$
BEGIN
 RETURN QUERY SELECT b.reports,b.candidates,b.completed=1
 FROM public.publish_health_projection_hours(tenant,ARRAY[device],ARRAY[bucket],maximum) b;
END $publish$;
REVOKE ALL ON FUNCTION public.publish_health_projection_reports(uuid,uuid,timestamptz,integer) FROM PUBLIC;

-- Queue before FK cascades or the synchronous compatibility projection can
-- lock derived rows. Every producer and consumer then locks hour -> reports.
DROP TRIGGER IF EXISTS queue_readmodel_change ON public.detector_health;
CREATE OR REPLACE TRIGGER health_projection_hour_fence BEFORE INSERT OR UPDATE OR DELETE ON public.detector_health
 FOR EACH ROW EXECUTE FUNCTION public.queue_health_projection_hour();
CREATE OR REPLACE TRIGGER health_projection_report_queue AFTER INSERT OR UPDATE OR DELETE ON public.detector_health
 FOR EACH ROW EXECUTE FUNCTION public.queue_health_projection_report();
