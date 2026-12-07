CREATE TABLE IF NOT EXISTS public.readmodel_shadow_overview_work (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 device_scoped boolean NOT NULL DEFAULT true CHECK(device_scoped),
 family text NOT NULL DEFAULT 'shadow' CHECK(family='shadow'),
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 16),
 dirty_models smallint NOT NULL DEFAULT 3 CHECK(dirty_models=3),
 PRIMARY KEY(organization_id,device_id,device_scoped,family,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_shadow_overview_work_due ON public.readmodel_shadow_overview_work
 (organization_id,available_at,queued_at,device_id,device_scoped,family,bucket_start);
CREATE INDEX IF NOT EXISTS readmodel_shadow_overview_work_window ON public.readmodel_shadow_overview_work
 (organization_id,family,bucket_start,device_scoped,device_id);

CREATE TABLE IF NOT EXISTS public.readmodel_shadow_overview_buckets (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 built_at timestamptz NOT NULL CHECK(isfinite(built_at)),
 source_events bigint NOT NULL CHECK(source_events BETWEEN 0 AND 60000),
 first_event timestamptz,
 last_event timestamptz,
 CHECK((source_events=0 AND first_event IS NULL AND last_event IS NULL) OR
  (source_events>0 AND first_event IS NOT NULL AND last_event IS NOT NULL AND first_event>=bucket_start
   AND last_event>=first_event AND last_event<bucket_start+interval '1 hour')),
 PRIMARY KEY(organization_id,device_id,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_shadow_overview_expiry
 ON public.readmodel_shadow_overview_buckets(organization_id,bucket_start,device_id);

-- Only bounded provider/action/kind counts are copied; labels and payloads remain
-- in their original protected storage.
CREATE TABLE IF NOT EXISTS public.readmodel_shadow_overview_rows (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL CHECK(octet_length(provider)<=800),
 action text NOT NULL CHECK(action IN ('observed','blocked')),
 kind text NOT NULL CHECK(kind IN ('prompt','navigation')),
 first_event timestamptz NOT NULL,
 last_event timestamptz NOT NULL,
 CHECK(first_event>=bucket_start AND last_event>=first_event AND last_event<bucket_start+interval '1 hour'),
 events bigint NOT NULL CHECK(events BETWEEN 1 AND 60000),
 PRIMARY KEY(organization_id,device_id,bucket_start,provider,action,kind),
 FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_shadow_overview_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_shadow_overview_window
 ON public.readmodel_shadow_overview_rows(organization_id,bucket_start,device_id) INCLUDE(provider,action,kind,events);

CREATE TABLE IF NOT EXISTS public.readmodel_shadow_overview_coverage (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 day date NOT NULL,
 cursor_set boolean NOT NULL DEFAULT false,
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 completed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(organization_id,day)
);

DO $shadow_overview_storage$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_shadow_overview_work','readmodel_shadow_overview_buckets','readmodel_shadow_overview_rows','readmodel_shadow_overview_coverage'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  IF relation='readmodel_shadow_overview_coverage' THEN CONTINUE; END IF;
  FOR n IN 0..15 LOOP
   part:=relation||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation,n);
   EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
   EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
   EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
  END LOOP;
 END LOOP;
END $shadow_overview_storage$;

CREATE OR REPLACE FUNCTION public.queue_shadow_overview_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $shadow_queue$
DECLARE source record; mutation integer; mutations integer; bucket timestamptz;
 previous_device uuid; previous_tenant uuid; previous_bucket timestamptz;
BEGIN
 IF TG_NARGS<>0 OR TG_OP NOT IN('INSERT','UPDATE','DELETE') OR NOT(
  TG_RELID='public.shadow_events'::regclass OR EXISTS(SELECT 1 FROM pg_inherits h
   WHERE h.inhrelid=TG_RELID AND h.inhparent='public.shadow_events'::regclass)) THEN
  RAISE EXCEPTION 'unsupported shadow overview source' USING ERRCODE='22023';
 END IF;
 mutations:=CASE WHEN TG_OP='UPDATE' THEN 2 ELSE 1 END;
 FOR mutation IN 1..mutations LOOP
  IF TG_OP='DELETE' OR (TG_OP='UPDATE' AND mutation=1) THEN source:=OLD; ELSE source:=NEW; END IF;
  IF source.source<>'browser' OR octet_length(source.provider)>800 OR NOT(source.kind='navigation' OR
   (source.kind='prompt' AND (source.characters>0 OR source.correlation_id=''))) THEN CONTINUE; END IF;
  bucket:=date_trunc('hour',source.occurred_at,'UTC');
  IF bucket+interval '1 hour'<=statement_timestamp()-interval '26 hours' THEN CONTINUE; END IF;
  IF mutation=2 AND (source.organization_id,source.device_id,bucket) IS NOT DISTINCT FROM
   (previous_tenant,previous_device,previous_bucket) THEN CONTINUE; END IF;
  previous_tenant:=source.organization_id;previous_device:=source.device_id;previous_bucket:=bucket;
  IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=source.organization_id)
  OR NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.organization_id=source.organization_id AND d.id=source.device_id) THEN CONTINUE; END IF;
  -- Even a no-op conflict pins the marker until the producer commits. The
  -- independent queue cannot be acknowledged by older conversation workers.
  INSERT INTO public.readmodel_shadow_overview_work(organization_id,device_id,bucket_start)
  VALUES(source.organization_id,source.device_id,bucket)
  ON CONFLICT ON CONSTRAINT readmodel_shadow_overview_work_pkey
  DO UPDATE SET dirty_models=3 WHERE readmodel_shadow_overview_work.dirty_models<>3;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $shadow_queue$;

CREATE OR REPLACE FUNCTION public.require_shadow_overview_producer() RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $shadow_producer$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.shadow_events'::regclass
 AND t.tgname='queue_shadow_overview_change' AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29
 AND t.tgnargs=0 AND t.tgfoid='public.queue_shadow_overview_change()'::regprocedure
 AND t.tgargs=''::bytea AND t.tgqual IS NULL AND NOT t.tgdeferrable) THEN
  RAISE EXCEPTION 'shadow overview producer is unavailable' USING ERRCODE='55000';
 END IF;
END $shadow_producer$;

CREATE OR REPLACE FUNCTION public.publish_shadow_overview_hours(tenant uuid,devices uuid[],starts timestamptz[]) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $shadow_publish$
DECLARE n integer:=cardinality(devices); first_day timestamptz; rows_count bigint; bytes_count bigint; markers integer;
 cutoff timestamptz; live_devices uuid[]; live_starts timestamptz[];
 published_rows public.readmodel_shadow_overview_rows[];
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_shadow_overview_producer();
 IF n NOT BETWEEN 1 AND 64 OR n IS DISTINCT FROM cardinality(starts)
 OR array_ndims(devices)<>1 OR array_ndims(starts)<>1 OR array_lower(devices,1)<>1 OR array_lower(starts,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(devices,starts) k(device,at) WHERE device IS NULL OR at IS NULL OR NOT isfinite(at)
  OR at<>date_trunc('hour',at,'UTC'))
 OR (SELECT count(*) FROM (SELECT DISTINCT device,at FROM unnest(devices,starts) k(device,at)) d)<>n THEN
  RAISE EXCEPTION 'invalid shadow overview publication scope' USING ERRCODE='22023';
 END IF;
 first_day:=date_trunc('day',starts[1],'UTC');
 IF EXISTS(SELECT 1 FROM unnest(starts) t(at) WHERE at<first_day OR at>=first_day+interval '24 hours') THEN
  RAISE EXCEPTION 'shadow overview publication crosses its day bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 PERFORM public.readmodel_lock_devices(tenant,devices,false);
 IF (SELECT count(*) FROM public.readmodel_shadow_overview_work w JOIN unnest(devices,starts) k(device,at)
  ON w.device_id=k.device AND w.bucket_start=k.at
  WHERE w.organization_id=tenant AND w.family='shadow' AND w.device_scoped)<>n THEN
  RAISE EXCEPTION 'shadow overview publication requires every dirty marker' USING ERRCODE='55000';
 END IF;
 -- A caller cannot bypass the producer/consumer fence by invoking this entry
 -- directly. The generic worker already owns these same row locks.
 PERFORM 1 FROM public.readmodel_shadow_overview_work w JOIN unnest(devices,starts) k(device,at)
  ON w.device_id=k.device AND w.bucket_start=k.at
  WHERE w.organization_id=tenant AND w.family='shadow' AND w.device_scoped
  ORDER BY w.device_id,w.bucket_start FOR UPDATE OF w NOWAIT;
 GET DIAGNOSTICS markers=ROW_COUNT;
 IF markers<>n THEN RAISE EXCEPTION 'shadow overview dirty markers changed' USING ERRCODE='55000'; END IF;
 cutoff:=greatest(date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours',public.conversation_retained_after());
 -- Expired summaries belong to the bounded SKIP LOCKED maintenance pass.
 -- A publisher must not wait on its purge-owned rows; older reads use source facts.
 SELECT array_agg(k.device ORDER BY k.device,k.at),array_agg(k.at ORDER BY k.device,k.at)
 INTO live_devices,live_starts FROM unnest(devices,starts) k(device,at) WHERE k.at+interval '1 hour'>cutoff;
 IF live_devices IS NULL THEN RETURN; END IF;
 WITH scoped_source AS MATERIALIZED (
  SELECT k.device,k.at,e.provider,e.action,e.kind,e.occurred_at FROM unnest(live_devices,live_starts) k(device,at)
  CROSS JOIN LATERAL(SELECT e.provider,e.action,e.kind,e.occurred_at FROM public.shadow_events e WHERE e.organization_id=tenant AND e.source='browser' AND octet_length(e.provider)<=800 AND (e.kind='navigation' OR (e.kind='prompt' AND (e.characters>0 OR e.correlation_id=''))) AND e.device_id=k.device
  AND e.occurred_at>=k.at AND e.occurred_at<k.at+interval '1 hour'
  AND e.occurred_at>=first_day AND e.occurred_at<first_day+interval '24 hours' OFFSET 0) e
  LIMIT 60001
 ), source_limits AS MATERIALIZED (
  SELECT count(*) AS events,coalesce(sum(octet_length(provider)+64),0) AS bytes FROM scoped_source
 )
 SELECT limits.events,limits.bytes,ARRAY(
  SELECT ROW(tenant,s.device,s.at,s.provider,s.action,s.kind,min(s.occurred_at),max(s.occurred_at),count(*))::public.readmodel_shadow_overview_rows
  FROM scoped_source s
  WHERE limits.events<=60000 AND limits.bytes<=8388608
  GROUP BY s.device,s.at,s.provider,s.action,s.kind
 ) INTO rows_count,bytes_count,published_rows
 FROM source_limits limits;
 IF rows_count>60000 OR bytes_count>8388608 THEN
  RAISE EXCEPTION 'shadow overview source batch exceeds its bound' USING ERRCODE='54000';
 END IF;
 DELETE FROM public.readmodel_shadow_overview_rows r USING unnest(live_devices,live_starts) k(device,at)
 WHERE r.organization_id=tenant AND r.device_id=k.device AND r.bucket_start=k.at
 AND NOT EXISTS(SELECT 1 FROM unnest(published_rows) p
  WHERE (p.device_id,p.bucket_start,p.provider,p.action,p.kind)=(r.device_id,r.bucket_start,r.provider,r.action,r.kind));
 WITH totals AS (
  SELECT r.device_id,r.bucket_start,sum(r.events) AS source_events,
   min(r.first_event) AS first_event,max(r.last_event) AS last_event
  FROM unnest(published_rows) r GROUP BY r.device_id,r.bucket_start
 )
 INSERT INTO public.readmodel_shadow_overview_buckets(organization_id,device_id,bucket_start,built_at,source_events,first_event,last_event)
 SELECT tenant,k.device,k.at,statement_timestamp(),coalesce(t.source_events,0),t.first_event,t.last_event
 FROM unnest(live_devices,live_starts) k(device,at)
 LEFT JOIN totals t ON t.device_id=k.device AND t.bucket_start=k.at
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=excluded.built_at,
  source_events=excluded.source_events,first_event=excluded.first_event,last_event=excluded.last_event;
 INSERT INTO public.readmodel_shadow_overview_rows AS current_row(organization_id,device_id,bucket_start,provider,action,kind,events,first_event,last_event)
 SELECT r.organization_id,r.device_id,r.bucket_start,r.provider,r.action,r.kind,r.events,r.first_event,r.last_event
 FROM unnest(published_rows) r
 ON CONFLICT(organization_id,device_id,bucket_start,provider,action,kind) DO UPDATE
  SET first_event=excluded.first_event,last_event=excluded.last_event,events=excluded.events
  WHERE (current_row.first_event,current_row.last_event,current_row.events)
   IS DISTINCT FROM (excluded.first_event,excluded.last_event,excluded.events);
END $shadow_publish$;

CREATE OR REPLACE FUNCTION public.enqueue_shadow_overview_day(tenant uuid,day_at timestamptz,maximum integer)
RETURNS TABLE(roots integer,queued bigint,completed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $shadow_backfill$
DECLARE checkpoint public.readmodel_shadow_overview_coverage; selected uuid[]; keys_devices uuid[]; keys_starts timestamptz[];
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_shadow_overview_producer();
 IF maximum NOT BETWEEN 1 AND 64 OR NOT isfinite(day_at) OR day_at<>date_trunc('day',day_at,'UTC')
 OR day_at<date_trunc('day',statement_timestamp(),'UTC')-interval '2 days'
 OR day_at>date_trunc('day',statement_timestamp(),'UTC') THEN
  RAISE EXCEPTION 'invalid shadow overview backfill bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 INSERT INTO public.readmodel_shadow_overview_coverage(organization_id,day) VALUES(tenant,(day_at AT TIME ZONE 'UTC')::date) ON CONFLICT DO NOTHING;
 SELECT c.* INTO STRICT checkpoint FROM public.readmodel_shadow_overview_coverage c
 WHERE c.organization_id=tenant AND c.day=(day_at AT TIME ZONE 'UTC')::date FOR UPDATE;
 roots:=0;queued:=0;completed:=checkpoint.completed;
 IF completed THEN RETURN NEXT; RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=tenant AND e.source='browser' AND octet_length(e.provider)<=800 AND (e.kind='navigation' OR (e.kind='prompt' AND (e.characters>0 OR e.correlation_id=''))) AND e.occurred_at>=day_at AND e.occurred_at<day_at+interval '24 hours') THEN
  completed:=true;
 ELSE
  IF checkpoint.cursor_set THEN
   SELECT array_agg(id ORDER BY id) INTO selected FROM (
    SELECT d.id FROM public.devices d WHERE d.organization_id=tenant AND d.id>checkpoint.device_id ORDER BY d.id LIMIT maximum) d;
  ELSE
   SELECT array_agg(id ORDER BY id) INTO selected FROM (
    SELECT d.id FROM public.devices d WHERE d.organization_id=tenant ORDER BY d.id LIMIT maximum) d;
  END IF;
  roots:=coalesce(cardinality(selected),0);completed:=roots<maximum;
  IF roots>0 THEN
   PERFORM public.readmodel_lock_devices(tenant,selected,false);
   SELECT array_agg(device_id ORDER BY device_id,bucket),array_agg(bucket ORDER BY device_id,bucket)
   INTO keys_devices,keys_starts FROM (
    SELECT e.device_id,date_trunc('hour',e.occurred_at,'UTC') AS bucket FROM public.shadow_events e
    WHERE e.organization_id=tenant AND e.source='browser' AND octet_length(e.provider)<=800 AND (e.kind='navigation' OR (e.kind='prompt' AND (e.characters>0 OR e.correlation_id=''))) AND e.device_id=ANY(selected)
    AND e.occurred_at>=day_at AND e.occurred_at<day_at+interval '24 hours'
    GROUP BY e.device_id,date_trunc('hour',e.occurred_at,'UTC')) k;
   INSERT INTO public.readmodel_shadow_overview_work(organization_id,device_id,device_scoped,family,bucket_start)
   SELECT tenant,k.device,true,'shadow',k.at FROM unnest(keys_devices,keys_starts) k(device,at)
   ORDER BY k.device,k.at ON CONFLICT ON CONSTRAINT readmodel_shadow_overview_work_pkey DO UPDATE
   SET dirty_models=readmodel_shadow_overview_work.dirty_models | excluded.dirty_models
   WHERE readmodel_shadow_overview_work.dirty_models<>(readmodel_shadow_overview_work.dirty_models | excluded.dirty_models);
   GET DIAGNOSTICS queued=ROW_COUNT;
   checkpoint.device_id:=selected[roots];checkpoint.cursor_set:=true;
  END IF;
 END IF;
 UPDATE public.readmodel_shadow_overview_coverage c SET device_id=checkpoint.device_id,cursor_set=checkpoint.cursor_set,completed=enqueue_shadow_overview_day.completed
 WHERE c.organization_id=tenant AND c.day=checkpoint.day;
 RETURN NEXT;
END $shadow_backfill$;

CREATE OR REPLACE FUNCTION public.next_shadow_overview_day(tenant uuid) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $shadow_next$
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_shadow_overview_producer();
 RETURN (SELECT d.at FROM generate_series(0,2) n(i)
 CROSS JOIN LATERAL(SELECT date_trunc('day',statement_timestamp(),'UTC')-n.i*interval '24 hours' AS at) d
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_shadow_overview_coverage c WHERE c.organization_id=tenant
 AND c.day=(d.at AT TIME ZONE 'UTC')::date AND c.completed) ORDER BY d.at DESC LIMIT 1);
END $shadow_next$;

CREATE OR REPLACE FUNCTION public.purge_shadow_overview(tenant uuid,maximum integer) RETURNS integer
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $shadow_purge$
DECLARE removed integer; cutoff timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_shadow_overview_producer();
 IF maximum NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid shadow overview purge bound' USING ERRCODE='22023'; END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 cutoff:=greatest(date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours',public.conversation_retained_after());
 WITH due AS MATERIALIZED (
  SELECT b.device_id,b.bucket_start FROM public.readmodel_shadow_overview_buckets b
  WHERE b.organization_id=tenant AND b.bucket_start+interval '1 hour'<=cutoff
  ORDER BY b.bucket_start,b.device_id LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_shadow_overview_buckets b USING due d
 WHERE b.organization_id=tenant AND b.device_id=d.device_id AND b.bucket_start=d.bucket_start;
 GET DIAGNOSTICS removed=ROW_COUNT;
 WITH due AS MATERIALIZED(SELECT c.day FROM public.readmodel_shadow_overview_coverage c WHERE c.organization_id=tenant
 AND c.day<(date_trunc('day',statement_timestamp(),'UTC')-interval '2 days')::date ORDER BY c.day LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_shadow_overview_coverage c USING due d WHERE c.organization_id=tenant AND c.day=d.day;
 RETURN removed;
END $shadow_purge$;

CREATE OR REPLACE FUNCTION public.read_shadow_overview(tenant uuid,requested_after timestamptz,requested_before timestamptz)
RETURNS TABLE(provider text,action text,kind text,occurred_at timestamptz,events bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $shadow_read$
DECLARE lower_bound timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_shadow_overview_producer();
 IF NOT isfinite(requested_after) OR NOT isfinite(requested_before) OR requested_after>requested_before
 OR requested_before>statement_timestamp() OR requested_before-requested_after>interval '25 hours' THEN
  RAISE EXCEPTION 'invalid shadow overview read window' USING ERRCODE='22023';
 END IF;
 lower_bound:=greatest(requested_after,public.conversation_retained_after());
 IF lower_bound>requested_before THEN RETURN; END IF;
 -- Enumeration plus committed dirty markers closes the snapshot. Older
 -- requested windows must not mistake expired summaries for an empty source.
 IF lower_bound<date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours'
 OR EXISTS(SELECT 1 FROM generate_series(date_trunc('day',lower_bound,'UTC'),date_trunc('day',requested_before,'UTC'),interval '24 hours') d(day_at)
  WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_shadow_overview_coverage c WHERE c.organization_id=tenant
   AND c.day=(d.day_at AT TIME ZONE 'UTC')::date AND c.completed)) THEN
  RETURN QUERY SELECT e.provider,e.action,e.kind,date_trunc('hour',e.occurred_at,'UTC'),count(*) FROM public.shadow_events e
   WHERE e.organization_id=tenant AND e.source='browser' AND octet_length(e.provider)<=800 AND (e.kind='navigation' OR (e.kind='prompt' AND (e.characters>0 OR e.correlation_id=''))) AND e.occurred_at>=lower_bound AND e.occurred_at<=requested_before
   GROUP BY e.provider,e.action,e.kind,date_trunc('hour',e.occurred_at,'UTC');
  RETURN;
 END IF;
 RETURN QUERY
 WITH usable AS MATERIALIZED (
  SELECT b.device_id,b.bucket_start FROM public.readmodel_shadow_overview_buckets b
  WHERE b.organization_id=tenant AND b.bucket_start<=requested_before AND b.bucket_start+interval '1 hour'>lower_bound
  AND (b.source_events=0 OR (b.first_event>=lower_bound AND b.last_event<=requested_before))
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_shadow_overview_work w WHERE w.organization_id=tenant
   AND w.device_id=b.device_id AND w.bucket_start=b.bucket_start AND w.device_scoped AND w.family='shadow')),
 raw_keys AS MATERIALIZED (
  SELECT w.device_id,w.bucket_start FROM public.readmodel_shadow_overview_work w
  WHERE w.organization_id=tenant AND w.device_scoped AND w.family='shadow'
  AND w.bucket_start<=requested_before AND w.bucket_start+interval '1 hour'>lower_bound
  UNION
  SELECT b.device_id,b.bucket_start FROM public.readmodel_shadow_overview_buckets b
  WHERE b.organization_id=tenant AND b.bucket_start<=requested_before AND b.bucket_start+interval '1 hour'>lower_bound
  AND NOT EXISTS(SELECT 1 FROM usable k WHERE k.device_id=b.device_id AND k.bucket_start=b.bucket_start)),
 all_counts AS (
  SELECT r.provider,r.action,r.kind,r.bucket_start AS at,r.events FROM usable k
  JOIN public.readmodel_shadow_overview_rows r ON r.organization_id=tenant AND r.device_id=k.device_id AND r.bucket_start=k.bucket_start
  UNION ALL
  SELECT e.provider,e.action,e.kind,date_trunc('hour',e.occurred_at,'UTC'),count(*) FROM raw_keys k
  CROSS JOIN LATERAL(SELECT e.provider,e.action,e.kind,e.occurred_at FROM public.shadow_events e
   WHERE e.organization_id=tenant AND e.source='browser' AND octet_length(e.provider)<=800 AND (e.kind='navigation' OR (e.kind='prompt' AND (e.characters>0 OR e.correlation_id=''))) AND e.device_id=k.device_id
   AND e.occurred_at>=k.bucket_start AND e.occurred_at<k.bucket_start+interval '1 hour'
   AND e.occurred_at>=lower_bound AND e.occurred_at<=requested_before OFFSET 0) e
  GROUP BY e.provider,e.action,e.kind,date_trunc('hour',e.occurred_at,'UTC'))
 SELECT c.provider,c.action,c.kind,c.at,sum(c.events)::bigint FROM all_counts c GROUP BY c.provider,c.action,c.kind,c.at;
END $shadow_read$;

REVOKE ALL ON FUNCTION public.require_shadow_overview_producer(),public.publish_shadow_overview_hours(uuid,uuid[],timestamptz[]),
 public.enqueue_shadow_overview_day(uuid,timestamptz,integer),public.purge_shadow_overview(uuid,integer),
 public.next_shadow_overview_day(uuid),public.read_shadow_overview(uuid,timestamptz,timestamptz) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.queue_shadow_overview_change() FROM PUBLIC;
