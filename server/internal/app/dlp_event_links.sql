-- This retained-fact link carries both dates across the foreign-key cascade.
-- Global replay receipts are separate and survive deletion of this link.
CREATE TABLE IF NOT EXISTS public.dlp_event_links (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 event_id uuid NOT NULL,
 event_occurred_at timestamptz NOT NULL,
 id uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,event_id,event_occurred_at,id,occurred_at),
 CONSTRAINT dlp_event_links_source_fk FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at)
 REFERENCES public.shadow_events(organization_id,device_id,id,occurred_at) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id,event_id);
CREATE INDEX IF NOT EXISTS dlp_event_links_source_time ON public.dlp_event_links(organization_id,event_occurred_at);
CREATE INDEX IF NOT EXISTS dlp_event_links_decision_time ON public.dlp_event_links(organization_id,occurred_at);
ALTER TABLE public.dlp_event_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dlp_event_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.dlp_event_links;
CREATE POLICY tenant ON public.dlp_event_links
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.dlp_event_links FROM PUBLIC;
DO $leaves$
DECLARE n integer; leaf text;
BEGIN
 FOR n IN 0..15 LOOP
  leaf:='dlp_event_links_h'||lpad(n::text,2,'0');
  EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.dlp_event_links FOR VALUES WITH (MODULUS 16,REMAINDER %s)',leaf,n);
  EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',leaf);
  EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',leaf);
  EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',leaf);
 END LOOP;
END $leaves$;

-- The duplicate-reservation trigger runs first and can cancel the INSERT.
-- This guard also controls the planning mode of the native source FK check.
CREATE OR REPLACE FUNCTION public.bind_dlp_event_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $link$
BEGIN
 IF NEW.event_id IS NOT NULL THEN
  INSERT INTO public.dlp_event_links(organization_id,device_id,event_id,event_occurred_at,id,occurred_at)
  VALUES(NEW.organization_id,NEW.device_id,NEW.event_id,NEW.event_occurred_at,NEW.id,NEW.occurred_at) ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $link$;
CREATE OR REPLACE FUNCTION public.cleanup_dlp_event_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $cleanup$
BEGIN
 IF OLD.event_id IS NOT NULL THEN
  DELETE FROM public.dlp_event_links WHERE organization_id=OLD.organization_id AND device_id=OLD.device_id
   AND event_id=OLD.event_id AND event_occurred_at=OLD.event_occurred_at AND id=OLD.id AND occurred_at=OLD.occurred_at;
 END IF;
 RETURN OLD;
END $cleanup$;
REVOKE ALL ON FUNCTION public.bind_dlp_event_link(),public.cleanup_dlp_event_link() FROM PUBLIC;
