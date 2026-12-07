CREATE TABLE IF NOT EXISTS public.readmodel_legacy_overview_buckets (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 built_at timestamptz NOT NULL CHECK(isfinite(built_at)),
 source_events bigint NOT NULL CHECK(source_events BETWEEN 0 AND 60000),
 PRIMARY KEY(organization_id,device_id,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_legacy_overview_expiry
 ON public.readmodel_legacy_overview_buckets(organization_id,bucket_start,device_id);

-- Only provider/action counts are copied; labels and payloads remain
-- in their original protected storage.
CREATE TABLE IF NOT EXISTS public.readmodel_legacy_overview_rows (
 organization_id uuid NOT NULL,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL,
 provider text NOT NULL CHECK(length(provider) BETWEEN 1 AND 100),
 action text NOT NULL CHECK(action IN ('observed','blocked')),
 events bigint NOT NULL CHECK(events BETWEEN 1 AND 60000),
 PRIMARY KEY(organization_id,device_id,bucket_start,provider,action),
 FOREIGN KEY(organization_id,device_id,bucket_start)
 REFERENCES public.readmodel_legacy_overview_buckets(organization_id,device_id,bucket_start) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_legacy_overview_window
 ON public.readmodel_legacy_overview_rows(organization_id,bucket_start,device_id) INCLUDE(provider,action,events);

CREATE TABLE IF NOT EXISTS public.readmodel_legacy_overview_coverage (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 day date NOT NULL,
 cursor_set boolean NOT NULL DEFAULT false,
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 completed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(organization_id,day)
);

DO $legacy_overview_storage$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_legacy_overview_buckets','readmodel_legacy_overview_rows','readmodel_legacy_overview_coverage'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  IF relation='readmodel_legacy_overview_coverage' THEN CONTINUE; END IF;
  FOR n IN 0..15 LOOP
   part:=relation||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation,n);
   EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
   EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
   EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
  END LOOP;
 END LOOP;
END $legacy_overview_storage$;

CREATE OR REPLACE FUNCTION public.require_legacy_overview_producer() RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $legacy_producer$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.events'::regclass
 AND t.tgname='queue_readmodel_change' AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29
 AND t.tgnargs=1 AND t.tgfoid='public.queue_readmodel_change()'::regprocedure
 AND t.tgargs=convert_to('legacy','UTF8')||decode('00','hex') AND t.tgqual IS NULL AND NOT t.tgdeferrable) THEN
  RAISE EXCEPTION 'legacy overview producer is unavailable' USING ERRCODE='55000';
 END IF;
END $legacy_producer$;

CREATE OR REPLACE FUNCTION public.publish_legacy_overview_hours(tenant uuid,devices uuid[],starts timestamptz[]) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $legacy_publish$
DECLARE n integer:=cardinality(devices); first_day timestamptz; rows_count bigint; bytes_count bigint; markers integer;
 cutoff timestamptz; live_devices uuid[]; live_starts timestamptz[];
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_legacy_overview_producer();
 IF n NOT BETWEEN 1 AND 64 OR n IS DISTINCT FROM cardinality(starts)
 OR array_ndims(devices)<>1 OR array_ndims(starts)<>1 OR array_lower(devices,1)<>1 OR array_lower(starts,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(devices,starts) k(device,at) WHERE device IS NULL OR at IS NULL OR NOT isfinite(at)
  OR at<>date_trunc('hour',at,'UTC'))
 OR (SELECT count(*) FROM (SELECT DISTINCT device,at FROM unnest(devices,starts) k(device,at)) d)<>n THEN
  RAISE EXCEPTION 'invalid legacy overview publication scope' USING ERRCODE='22023';
 END IF;
 first_day:=date_trunc('day',starts[1],'UTC');
 IF EXISTS(SELECT 1 FROM unnest(starts) t(at) WHERE at<first_day OR at>=first_day+interval '24 hours') THEN
  RAISE EXCEPTION 'legacy overview publication crosses its day bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 PERFORM public.readmodel_lock_devices(tenant,devices,false);
 IF (SELECT count(*) FROM public.readmodel_work w JOIN unnest(devices,starts) k(device,at)
  ON w.device_id=k.device AND w.bucket_start=k.at
  WHERE w.organization_id=tenant AND w.family='legacy' AND w.device_scoped)<>n THEN
  RAISE EXCEPTION 'legacy overview publication requires every dirty marker' USING ERRCODE='55000';
 END IF;
 -- A caller cannot bypass the producer/consumer fence by invoking this entry
 -- directly. The generic worker already owns these same row locks.
 PERFORM 1 FROM public.readmodel_work w JOIN unnest(devices,starts) k(device,at)
  ON w.device_id=k.device AND w.bucket_start=k.at
  WHERE w.organization_id=tenant AND w.family='legacy' AND w.device_scoped
  ORDER BY w.device_id,w.bucket_start FOR UPDATE OF w NOWAIT;
 GET DIAGNOSTICS markers=ROW_COUNT;
 IF markers<>n THEN RAISE EXCEPTION 'legacy overview dirty markers changed' USING ERRCODE='55000'; END IF;
 cutoff:=greatest(date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours',public.conversation_retained_after());
 DELETE FROM public.readmodel_legacy_overview_buckets b USING unnest(devices,starts) k(device,at)
 WHERE b.organization_id=tenant AND b.device_id=k.device AND b.bucket_start=k.at AND k.at+interval '1 hour'<=cutoff;
 SELECT array_agg(k.device ORDER BY k.device,k.at),array_agg(k.at ORDER BY k.device,k.at)
 INTO live_devices,live_starts FROM unnest(devices,starts) k(device,at) WHERE k.at+interval '1 hour'>cutoff;
 IF live_devices IS NULL THEN RETURN; END IF;
 SELECT count(*),coalesce(sum(octet_length(e.provider)+64),0) INTO rows_count,bytes_count FROM (
  SELECT e.provider FROM unnest(live_devices,live_starts) k(device,at)
  CROSS JOIN LATERAL(SELECT e.provider FROM public.events e
   WHERE e.organization_id=tenant AND e.device_id=k.device AND e.occurred_at>=k.at AND e.occurred_at<k.at+interval '1 hour'
   AND e.occurred_at>=first_day AND e.occurred_at<first_day+interval '24 hours' OFFSET 0) e
  LIMIT 60001) e;
 IF rows_count>60000 OR bytes_count>8388608 THEN
  RAISE EXCEPTION 'legacy overview source batch exceeds its bound' USING ERRCODE='54000';
 END IF;
 DELETE FROM public.readmodel_legacy_overview_rows r USING unnest(live_devices,live_starts) k(device,at)
 WHERE r.organization_id=tenant AND r.device_id=k.device AND r.bucket_start=k.at;
 INSERT INTO public.readmodel_legacy_overview_buckets(organization_id,device_id,bucket_start,built_at,source_events)
 SELECT tenant,k.device,k.at,statement_timestamp(),0 FROM unnest(live_devices,live_starts) k(device,at)
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=excluded.built_at,source_events=0;
 INSERT INTO public.readmodel_legacy_overview_rows(organization_id,device_id,bucket_start,provider,action,events)
 SELECT tenant,k.device,k.at,e.provider,e.action,count(*) FROM unnest(live_devices,live_starts) k(device,at)
 CROSS JOIN LATERAL(SELECT e.provider,e.action FROM public.events e WHERE e.organization_id=tenant AND e.device_id=k.device
 AND e.occurred_at>=k.at AND e.occurred_at<k.at+interval '1 hour'
 AND e.occurred_at>=first_day AND e.occurred_at<first_day+interval '24 hours' OFFSET 0) e
 GROUP BY k.device,k.at,e.provider,e.action;
 UPDATE public.readmodel_legacy_overview_buckets b SET source_events=coalesce((
  SELECT sum(r.events) FROM public.readmodel_legacy_overview_rows r
  WHERE r.organization_id=b.organization_id AND r.device_id=b.device_id AND r.bucket_start=b.bucket_start),0)
 FROM unnest(live_devices,live_starts) k(device,at)
 WHERE b.organization_id=tenant AND b.device_id=k.device AND b.bucket_start=k.at;
END $legacy_publish$;

CREATE OR REPLACE FUNCTION public.enqueue_legacy_overview_day(tenant uuid,day_at timestamptz,maximum integer)
RETURNS TABLE(roots integer,queued bigint,completed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $legacy_backfill$
DECLARE checkpoint public.readmodel_legacy_overview_coverage; selected uuid[]; keys_devices uuid[]; keys_starts timestamptz[];
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_legacy_overview_producer();
 IF maximum NOT BETWEEN 1 AND 64 OR NOT isfinite(day_at) OR day_at<>date_trunc('day',day_at,'UTC')
 OR day_at<date_trunc('day',statement_timestamp(),'UTC')-interval '2 days'
 OR day_at>date_trunc('day',statement_timestamp(),'UTC') THEN
  RAISE EXCEPTION 'invalid legacy overview backfill bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 INSERT INTO public.readmodel_legacy_overview_coverage(organization_id,day) VALUES(tenant,(day_at AT TIME ZONE 'UTC')::date) ON CONFLICT DO NOTHING;
 SELECT c.* INTO STRICT checkpoint FROM public.readmodel_legacy_overview_coverage c
 WHERE c.organization_id=tenant AND c.day=(day_at AT TIME ZONE 'UTC')::date FOR UPDATE;
 roots:=0;queued:=0;completed:=checkpoint.completed;
 IF completed THEN RETURN NEXT; RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE e.organization_id=tenant AND e.occurred_at>=day_at AND e.occurred_at<day_at+interval '24 hours') THEN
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
    SELECT e.device_id,date_trunc('hour',e.occurred_at,'UTC') AS bucket FROM public.events e
    WHERE e.organization_id=tenant AND e.device_id=ANY(selected)
    AND e.occurred_at>=day_at AND e.occurred_at<day_at+interval '24 hours'
    GROUP BY e.device_id,date_trunc('hour',e.occurred_at,'UTC')) k;
   INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
   SELECT tenant,k.device,true,'legacy',k.at FROM unnest(keys_devices,keys_starts) k(device,at)
   ORDER BY k.device,k.at ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE
   SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
   WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models);
   GET DIAGNOSTICS queued=ROW_COUNT;
   checkpoint.device_id:=selected[roots];checkpoint.cursor_set:=true;
  END IF;
 END IF;
 UPDATE public.readmodel_legacy_overview_coverage c SET device_id=checkpoint.device_id,cursor_set=checkpoint.cursor_set,completed=enqueue_legacy_overview_day.completed
 WHERE c.organization_id=tenant AND c.day=checkpoint.day;
 RETURN NEXT;
END $legacy_backfill$;

CREATE OR REPLACE FUNCTION public.next_legacy_overview_day(tenant uuid) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $legacy_next$
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_legacy_overview_producer();
 RETURN (SELECT d.at FROM generate_series(0,2) n(i)
 CROSS JOIN LATERAL(SELECT date_trunc('day',statement_timestamp(),'UTC')-n.i*interval '24 hours' AS at) d
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_legacy_overview_coverage c WHERE c.organization_id=tenant
 AND c.day=(d.at AT TIME ZONE 'UTC')::date AND c.completed) ORDER BY d.at DESC LIMIT 1);
END $legacy_next$;

CREATE OR REPLACE FUNCTION public.purge_legacy_overview(tenant uuid,maximum integer) RETURNS integer
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $legacy_purge$
DECLARE removed integer; cutoff timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_legacy_overview_producer();
 IF maximum NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid legacy overview purge bound' USING ERRCODE='22023'; END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 cutoff:=greatest(date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours',public.conversation_retained_after());
 WITH due AS MATERIALIZED (
  SELECT b.device_id,b.bucket_start FROM public.readmodel_legacy_overview_buckets b
  WHERE b.organization_id=tenant AND b.bucket_start+interval '1 hour'<=cutoff
  ORDER BY b.bucket_start,b.device_id LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_legacy_overview_buckets b USING due d
 WHERE b.organization_id=tenant AND b.device_id=d.device_id AND b.bucket_start=d.bucket_start;
 GET DIAGNOSTICS removed=ROW_COUNT;
 WITH due AS MATERIALIZED(SELECT c.day FROM public.readmodel_legacy_overview_coverage c WHERE c.organization_id=tenant
 AND c.day<(date_trunc('day',statement_timestamp(),'UTC')-interval '2 days')::date ORDER BY c.day LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_legacy_overview_coverage c USING due d WHERE c.organization_id=tenant AND c.day=d.day;
 RETURN removed;
END $legacy_purge$;

CREATE OR REPLACE FUNCTION public.read_legacy_overview(tenant uuid,requested_after timestamptz,requested_before timestamptz)
RETURNS TABLE(provider text,action text,occurred_at timestamptz,events bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $legacy_read$
DECLARE lower_bound timestamptz; full_start timestamptz; full_end timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_legacy_overview_producer();
 IF NOT isfinite(requested_after) OR NOT isfinite(requested_before) OR requested_after>requested_before
 OR requested_before>statement_timestamp() OR requested_before-requested_after>interval '25 hours' THEN
  RAISE EXCEPTION 'invalid legacy overview read window' USING ERRCODE='22023';
 END IF;
 lower_bound:=greatest(requested_after,public.conversation_retained_after());
 IF lower_bound>requested_before THEN RETURN; END IF;
 -- Coverage certifies enumeration, not publication. Dirty device/hours always
 -- read their source in this statement's snapshot, including concurrent writes.
 IF lower_bound<date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours'
 OR EXISTS(SELECT 1 FROM generate_series(date_trunc('day',lower_bound,'UTC'),date_trunc('day',requested_before,'UTC'),interval '24 hours') d(day_at)
  WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_legacy_overview_coverage c WHERE c.organization_id=tenant
   AND c.day=(d.day_at AT TIME ZONE 'UTC')::date AND c.completed)) THEN
  RETURN QUERY SELECT e.provider,e.action,date_trunc('hour',e.occurred_at,'UTC'),count(*) FROM public.events e
   WHERE e.organization_id=tenant AND e.occurred_at>=lower_bound AND e.occurred_at<=requested_before
   GROUP BY e.provider,e.action,date_trunc('hour',e.occurred_at,'UTC');
  RETURN;
 END IF;
 full_start:=date_trunc('hour',lower_bound,'UTC');
 IF full_start<lower_bound THEN full_start:=full_start+interval '1 hour'; END IF;
 full_end:=date_trunc('hour',requested_before,'UTC');
 RETURN QUERY
 WITH cached AS (
  SELECT r.provider,r.action,r.bucket_start AS at,r.events FROM public.readmodel_legacy_overview_rows r
  WHERE r.organization_id=tenant AND r.bucket_start>=full_start AND r.bucket_start<full_end
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.family='legacy' AND w.device_scoped
   AND w.device_id=r.device_id AND w.bucket_start=r.bucket_start)),
 dirty AS MATERIALIZED (
  SELECT w.device_id,w.bucket_start FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.family='legacy' AND w.device_scoped
  AND w.bucket_start>=full_start AND w.bucket_start<full_end),
 uncached AS (
  SELECT e.provider,e.action,e.occurred_at FROM dirty k
  CROSS JOIN LATERAL(SELECT e.provider,e.action,e.occurred_at FROM public.events e
   WHERE e.organization_id=tenant AND e.device_id=k.device_id AND e.occurred_at>=k.bucket_start AND e.occurred_at<k.bucket_start+interval '1 hour'
   AND e.occurred_at>=full_start AND e.occurred_at<full_end OFFSET 0) e
  UNION ALL
  SELECT e.provider,e.action,e.occurred_at FROM public.events e WHERE e.organization_id=tenant
  AND e.occurred_at>=lower_bound AND e.occurred_at<full_start AND e.occurred_at<=requested_before
  UNION ALL
  SELECT e.provider,e.action,e.occurred_at FROM public.events e WHERE e.organization_id=tenant
  AND e.occurred_at>=greatest(full_start,full_end) AND e.occurred_at<=requested_before),
 all_counts AS (
  SELECT c.provider,c.action,c.at,c.events FROM cached c
  UNION ALL SELECT u.provider,u.action,date_trunc('hour',u.occurred_at,'UTC'),count(*) FROM uncached u
  GROUP BY u.provider,u.action,date_trunc('hour',u.occurred_at,'UTC'))
 SELECT c.provider,c.action,c.at,sum(c.events)::bigint FROM all_counts c GROUP BY c.provider,c.action,c.at;
END $legacy_read$;

REVOKE ALL ON FUNCTION public.require_legacy_overview_producer(),public.publish_legacy_overview_hours(uuid,uuid[],timestamptz[]),
 public.enqueue_legacy_overview_day(uuid,timestamptz,integer),public.purge_legacy_overview(uuid,integer),
 public.next_legacy_overview_day(uuid),public.read_legacy_overview(uuid,timestamptz,timestamptz) FROM PUBLIC;
