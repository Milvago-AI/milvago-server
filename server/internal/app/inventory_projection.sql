CREATE TABLE IF NOT EXISTS public.detector_candidate_observations (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 report_id uuid NOT NULL,
 domain text NOT NULL CHECK(length(domain) BETWEEN 1 AND 253),
 observations bigint NOT NULL,
 window_end timestamptz,
 received_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,report_id,domain),
 FOREIGN KEY(organization_id,device_id,report_id)
 REFERENCES public.detector_health(organization_id,device_id,id) ON DELETE CASCADE
);
ALTER TABLE public.detector_candidate_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.detector_candidate_observations FORCE ROW LEVEL SECURITY;
DO $policy$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname='public' AND tablename='detector_candidate_observations' AND policyname='tenant') THEN
  CREATE POLICY tenant ON public.detector_candidate_observations
   USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
   WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
 END IF;
END $policy$;
REVOKE ALL ON public.detector_candidate_observations FROM PUBLIC;
CREATE INDEX IF NOT EXISTS detector_candidate_observations_received
 ON public.detector_candidate_observations(organization_id,received_at,domain,device_id)
 INCLUDE(observations,window_end);

-- The source row and its projection commit together, including replays and purges.
-- Runtime callers cannot execute this function or modify the projection directly.
CREATE OR REPLACE FUNCTION public.project_detector_candidates() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $function$
BEGIN
 IF TG_OP='UPDATE' THEN
  DELETE FROM public.detector_candidate_observations
   WHERE organization_id=OLD.organization_id AND device_id=OLD.device_id AND report_id=OLD.id AND received_at=OLD.received_at;
 END IF;
 INSERT INTO public.detector_candidate_observations(organization_id,device_id,report_id,domain,observations,window_end,received_at)
 SELECT NEW.organization_id,NEW.device_id,NEW.id,p->>'domain',sum((p->>'count')::bigint)::bigint,NEW.window_end,NEW.received_at
 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(NEW.payload->'candidates')='array' THEN NEW.payload->'candidates' ELSE '[]'::jsonb END) p
 GROUP BY p->>'domain';
 RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION public.project_detector_candidates() FROM PUBLIC;
CREATE OR REPLACE TRIGGER project_detector_candidates AFTER INSERT OR UPDATE ON public.detector_health
 FOR EACH ROW EXECUTE FUNCTION public.project_detector_candidates();

CREATE TABLE IF NOT EXISTS public.storage_backfills (
 task text PRIMARY KEY CHECK(task IN ('inventory_candidates_v1','event_registry_v1','content_event_time_v1','dlp_event_time_v1','health_registry_v1','legacy_registry_v1','audit_registry_v1','audit_outbox_time_v1','dlp_registry_v1')),
 organization_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 report_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 cursor_set boolean NOT NULL DEFAULT false,
 completed boolean NOT NULL DEFAULT false,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON public.storage_backfills FROM PUBLIC;
ALTER TABLE public.storage_backfills ADD COLUMN IF NOT EXISTS cursor_set boolean NOT NULL DEFAULT false;
ALTER TABLE public.storage_backfills DROP CONSTRAINT IF EXISTS storage_backfills_task_check;
ALTER TABLE public.storage_backfills ADD CONSTRAINT storage_backfills_task_check CHECK(task IN ('inventory_candidates_v1','event_registry_v1','content_event_time_v1','dlp_event_time_v1','health_registry_v1','legacy_registry_v1','audit_registry_v1','audit_outbox_time_v1','dlp_registry_v1'));
INSERT INTO public.storage_backfills(task) VALUES('inventory_candidates_v1'),('event_registry_v1'),('content_event_time_v1'),('dlp_event_time_v1'),('health_registry_v1'),('legacy_registry_v1'),('audit_registry_v1'),('audit_outbox_time_v1'),('dlp_registry_v1') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT (SELECT count(*)=9 FROM public.storage_backfills WHERE task IN ('inventory_candidates_v1','event_registry_v1','content_event_time_v1','dlp_event_time_v1','health_registry_v1','legacy_registry_v1','audit_registry_v1','audit_outbox_time_v1','dlp_registry_v1') AND completed)
 AND NOT EXISTS(SELECT 1 FROM public.storage_backfills WHERE NOT completed)
$ready$;
REVOKE ALL ON FUNCTION public.milvago_storage_ready() FROM PUBLIC;

-- Inventory reads event identity as well as counters; the previous index omitted id.
CREATE INDEX IF NOT EXISTS shadow_events_presence_cover
 ON public.shadow_events(organization_id,provider,device_id,user_key)
 INCLUDE(action,occurred_at,id) WHERE detector='presence';
