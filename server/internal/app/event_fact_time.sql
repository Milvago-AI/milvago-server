ALTER TABLE public.shadow_content ADD COLUMN IF NOT EXISTS event_occurred_at timestamptz;
ALTER TABLE public.dlp_decisions ADD COLUMN IF NOT EXISTS event_occurred_at timestamptz;
DO $backfill$ BEGIN
 IF NOT (SELECT attnotnull FROM pg_attribute WHERE attrelid='public.shadow_content'::regclass AND attname='event_occurred_at') THEN
  CREATE INDEX IF NOT EXISTS shadow_content_time_backfill ON public.shadow_content(organization_id,device_id,event_id) WHERE event_occurred_at IS NULL;
 END IF;
END $backfill$;
DO $dlp_backfill$ BEGIN
 IF NOT (SELECT attnotnull FROM pg_attribute WHERE attrelid='public.dlp_decisions'::regclass AND attname='event_occurred_at') THEN
  CREATE INDEX IF NOT EXISTS dlp_decisions_time_backfill ON public.dlp_decisions(organization_id,id) WHERE event_occurred_at IS NULL;
 END IF;
END $dlp_backfill$;
CREATE INDEX IF NOT EXISTS dlp_decisions_event_retirement ON public.dlp_decisions(organization_id,event_occurred_at,id) WHERE event_id IS NOT NULL;

-- A temporary legacy-table index supplies the complete referenced key. The
-- partitioned replacement will use this key as its primary key instead.
DO $index$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid='public.shadow_events'::regclass AND i.indisunique AND i.indisvalid
  AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=4
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum WHERE p.n<=i.indnkeyatts ORDER BY p.n)=ARRAY['organization_id','device_id','id','occurred_at']) THEN
  CREATE UNIQUE INDEX IF NOT EXISTS shadow_events_fact_time ON public.shadow_events(organization_id,device_id,id,occurred_at);
 END IF;
END $index$;

CREATE OR REPLACE FUNCTION public.bind_event_fact_time() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bind$
DECLARE anchor timestamptz;
BEGIN
 IF TG_ARGV[0] NOT IN ('content','dlp') THEN RAISE EXCEPTION 'unsupported fact-time binding'; END IF;
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.device_id,NEW.event_id) IS DISTINCT FROM (OLD.organization_id,OLD.device_id,OLD.event_id)
   OR (OLD.event_occurred_at IS NOT NULL AND NEW.event_occurred_at IS DISTINCT FROM OLD.event_occurred_at) THEN
   RAISE EXCEPTION 'fact identity and event time are immutable' USING ERRCODE='22023';
  END IF;
 END IF;
 IF TG_ARGV[0]='dlp' AND NEW.event_id IS NULL THEN
  anchor := NEW.occurred_at;
 ELSE
  SELECT occurred_at INTO STRICT anchor FROM public.event_registry
   WHERE organization_id=NEW.organization_id AND device_id=NEW.device_id AND event_id=NEW.event_id;
 END IF;
 IF NEW.event_occurred_at IS NOT NULL AND NEW.event_occurred_at<>anchor THEN
  RAISE EXCEPTION 'event time does not match its stable locator' USING ERRCODE='22023';
 END IF;
 NEW.event_occurred_at := anchor;
 RETURN NEW;
END $bind$;
REVOKE ALL ON FUNCTION public.bind_event_fact_time() FROM PUBLIC;
CREATE OR REPLACE TRIGGER bind_event_fact_time BEFORE INSERT OR UPDATE ON public.shadow_content
 FOR EACH ROW EXECUTE FUNCTION public.bind_event_fact_time('content');
CREATE OR REPLACE TRIGGER bind_event_fact_time BEFORE INSERT OR UPDATE ON public.dlp_decisions
 FOR EACH ROW EXECUTE FUNCTION public.bind_event_fact_time('dlp');

DO $constraints$
DECLARE relation_name text; expected_name text;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['shadow_content','dlp_decisions'] LOOP
  expected_name := relation_name||'_event_time_fk';
  -- The live DLP relay supplies both dates to the native deletion cascade.
  IF relation_name='dlp_decisions' AND EXISTS(SELECT 1 FROM pg_constraint k
   WHERE k.conrelid='public.dlp_decisions'::regclass AND k.conname=expected_name
   AND k.contype='f' AND k.confrelid=to_regclass('public.dlp_event_links')
   AND k.confdeltype='c' AND k.confupdtype='a' AND k.confmatchtype='s'
   AND k.convalidated AND NOT k.condeferrable
   AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at']
   AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at']) THEN
   CONTINUE;
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('public.'||relation_name) AND conname=expected_name) THEN
   EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at) REFERENCES public.shadow_events(organization_id,device_id,id,occurred_at) ON DELETE CASCADE NOT VALID',relation_name,expected_name);
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass('public.'||relation_name) AND k.conname=expected_name
   AND k.contype='f' AND k.confrelid='public.shadow_events'::regclass AND k.confdeltype='c'
   AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','event_id','event_occurred_at']
   AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','id','occurred_at']) THEN
   RAISE EXCEPTION 'incompatible event-time foreign key';
  END IF;
 END LOOP;
END $constraints$;
