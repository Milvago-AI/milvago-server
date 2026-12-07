-- A negative envelope stores no event identities, ciphertext, or user metadata.
CREATE TABLE IF NOT EXISTS public.readmodel_content_hours (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 device_id uuid NOT NULL,
 bucket_start timestamptz NOT NULL CHECK(isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')),
 built_at timestamptz NOT NULL CHECK(isfinite(built_at)),
 has_rows boolean NOT NULL,
 PRIMARY KEY(organization_id,device_id,bucket_start),
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE
) PARTITION BY HASH(organization_id,device_id);
CREATE INDEX IF NOT EXISTS readmodel_content_expiry ON public.readmodel_content_hours(organization_id,bucket_start,device_id);
CREATE TABLE IF NOT EXISTS public.readmodel_content_coverage (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 day date NOT NULL,
 cursor_set boolean NOT NULL DEFAULT false,
 device_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 completed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(organization_id,day)
);
DO $content_storage$
DECLARE relation text; n integer; part text;
BEGIN
 FOREACH relation IN ARRAY ARRAY['readmodel_content_hours','readmodel_content_coverage'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON public.%I',relation);
  EXECUTE format('CREATE POLICY tenant ON public.%I USING(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid) WITH CHECK(organization_id=nullif(current_setting(''milvago.organization_id'',true),'''')::uuid)',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  IF relation='readmodel_content_coverage' THEN CONTINUE; END IF;
  FOR n IN 0..15 LOOP
   part:=relation||'_h'||lpad(n::text,2,'0');
   EXECUTE format('CREATE TABLE IF NOT EXISTS milvago_storage.%I PARTITION OF public.%I FOR VALUES WITH (MODULUS 16, REMAINDER %s)',part,relation,n);
   EXECUTE format('ALTER TABLE milvago_storage.%I ENABLE ROW LEVEL SECURITY',part);
   EXECUTE format('ALTER TABLE milvago_storage.%I FORCE ROW LEVEL SECURITY',part);
   EXECUTE format('REVOKE ALL ON milvago_storage.%I FROM PUBLIC',part);
  END LOOP;
 END LOOP;
END $content_storage$;

CREATE OR REPLACE FUNCTION public.require_content_envelope_producer() RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $content_producer$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.shadow_content'::regclass
 AND t.tgname='queue_readmodel_change' AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29
 AND t.tgnargs=1 AND t.tgfoid='public.queue_readmodel_change()'::regprocedure
 AND t.tgargs=convert_to('content','UTF8')||decode('00','hex') AND t.tgqual IS NULL AND NOT t.tgdeferrable) THEN
  RAISE EXCEPTION 'content envelope producer is unavailable' USING ERRCODE='55000';
 END IF;
END $content_producer$;

CREATE OR REPLACE FUNCTION public.content_hour_empty(tenant uuid,device uuid,anchor timestamptz) RETURNS boolean
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $content_empty$
DECLARE at timestamptz:=date_trunc('hour',anchor,'UTC');
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'content availability scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM public.require_content_envelope_producer();
 -- The cache is short-lived. Retained history outside it uses the source reader.
 IF NOT isfinite(anchor) OR at+interval '1 hour'<=date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours' THEN RETURN false; END IF;
 RETURN EXISTS(SELECT 1 FROM public.readmodel_content_hours h
  WHERE h.organization_id=tenant AND h.device_id=device AND h.bucket_start=at
  AND h.built_at<=transaction_timestamp() AND NOT h.has_rows
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant
   AND w.device_id=device AND w.device_scoped AND w.family='content' AND w.bucket_start=at));
END $content_empty$;

CREATE OR REPLACE FUNCTION public.publish_content_hours(tenant uuid,devices uuid[],starts timestamptz[]) RETURNS void
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $content_publish$
DECLARE n integer:=cardinality(devices); first_day timestamptz; markers integer;
 live_devices uuid[]; live_starts timestamptz[]; cutoff timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_content_envelope_producer();
 IF n NOT BETWEEN 1 AND 64 OR n IS DISTINCT FROM cardinality(starts)
 OR array_ndims(devices)<>1 OR array_ndims(starts)<>1 OR array_lower(devices,1)<>1 OR array_lower(starts,1)<>1
 OR EXISTS(SELECT 1 FROM unnest(devices,starts) k(device,at) WHERE device IS NULL OR at IS NULL OR NOT isfinite(at) OR at<>date_trunc('hour',at,'UTC'))
 OR (SELECT count(*) FROM (SELECT DISTINCT device,at FROM unnest(devices,starts) k(device,at)) d)<>n THEN
  RAISE EXCEPTION 'invalid content envelope scope' USING ERRCODE='22023';
 END IF;
 first_day:=date_trunc('day',starts[1],'UTC');
 IF EXISTS(SELECT 1 FROM unnest(starts) t(at) WHERE at<first_day OR at>=first_day+interval '24 hours') THEN
  RAISE EXCEPTION 'content envelope publication crosses its day bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 PERFORM public.readmodel_lock_devices(tenant,devices,false);
 PERFORM 1 FROM public.readmodel_work w JOIN unnest(devices,starts) k(device,at)
 ON w.device_id=k.device AND w.bucket_start=k.at
 WHERE w.organization_id=tenant AND w.family='content' AND w.device_scoped
 ORDER BY w.device_id,w.bucket_start FOR UPDATE OF w NOWAIT;
 GET DIAGNOSTICS markers=ROW_COUNT;
 IF markers<>n THEN RAISE EXCEPTION 'content envelope requires every dirty marker' USING ERRCODE='55000'; END IF;
 cutoff:=date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours';
 DELETE FROM public.readmodel_content_hours h USING unnest(devices,starts) k(device,at)
 WHERE h.organization_id=tenant AND h.device_id=k.device AND h.bucket_start=k.at AND k.at+interval '1 hour'<=cutoff;
 SELECT array_agg(k.device ORDER BY k.device,k.at),array_agg(k.at ORDER BY k.device,k.at)
 INTO live_devices,live_starts FROM unnest(devices,starts) k(device,at) WHERE k.at+interval '1 hour'>cutoff;
 IF live_devices IS NULL THEN RETURN; END IF;
 -- Absence alone is cached. A single physical row requires an exact source
 -- read, including its expiry, so an hour never needs a count or a full scan.
 INSERT INTO public.readmodel_content_hours(organization_id,device_id,bucket_start,built_at,has_rows)
 SELECT tenant,k.device,k.at,statement_timestamp(),EXISTS(SELECT 1 FROM public.shadow_content c
  WHERE c.organization_id=tenant AND c.device_id=k.device
  AND c.event_occurred_at>=k.at AND c.event_occurred_at<k.at+interval '1 hour'
  AND c.event_occurred_at>=first_day AND c.event_occurred_at<first_day+interval '24 hours')
 FROM unnest(live_devices,live_starts) k(device,at)
 ON CONFLICT(organization_id,device_id,bucket_start)
 DO UPDATE SET built_at=excluded.built_at,has_rows=excluded.has_rows;
END $content_publish$;

CREATE OR REPLACE FUNCTION public.enqueue_content_day(tenant uuid,day_at timestamptz,maximum integer)
RETURNS TABLE(roots integer,queued bigint,completed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $content_backfill$
DECLARE
 checkpoint public.readmodel_content_coverage;
 selected uuid[];
 cutoff_at timestamptz := date_trunc('hour',statement_timestamp(),'UTC')-interval '26 hours';
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_content_envelope_producer();
 IF maximum NOT BETWEEN 1 AND 64 OR NOT isfinite(day_at) OR day_at<>date_trunc('day',day_at,'UTC')
 OR day_at<date_trunc('day',statement_timestamp(),'UTC')-interval '2 days' OR day_at>date_trunc('day',statement_timestamp(),'UTC') THEN
  RAISE EXCEPTION 'invalid content envelope backfill bound' USING ERRCODE='22023';
 END IF;
 PERFORM public.readmodel_lock_parents(tenant);
 INSERT INTO public.readmodel_content_coverage(organization_id,day) VALUES(tenant,(day_at AT TIME ZONE 'UTC')::date) ON CONFLICT DO NOTHING;
 SELECT c.* INTO STRICT checkpoint FROM public.readmodel_content_coverage c
 WHERE c.organization_id=tenant AND c.day=(day_at AT TIME ZONE 'UTC')::date FOR UPDATE;
 roots:=0;queued:=0;completed:=checkpoint.completed;
 IF completed THEN RETURN NEXT; RETURN; END IF;
 -- A day whose last bucket has expired cannot enqueue any content work.
 IF day_at+interval '24 hours'>cutoff_at THEN
  IF checkpoint.cursor_set THEN
   SELECT array_agg(id ORDER BY id) INTO selected FROM(SELECT d.id FROM public.devices d WHERE d.organization_id=tenant AND d.id>checkpoint.device_id ORDER BY d.id LIMIT maximum) d;
  ELSE
   SELECT array_agg(id ORDER BY id) INTO selected FROM(SELECT d.id FROM public.devices d WHERE d.organization_id=tenant ORDER BY d.id LIMIT maximum) d;
  END IF;
 END IF;
 roots:=coalesce(cardinality(selected),0);completed:=roots<maximum;
 IF roots>0 THEN
  PERFORM public.readmodel_lock_devices(tenant,selected,false);
  INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
  SELECT tenant,device,true,'content',day_at+n*interval '1 hour' FROM unnest(selected) d(device) CROSS JOIN generate_series(0,23) n
  WHERE day_at+(n+1)*interval '1 hour'>cutoff_at
  ORDER BY device,n ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE
  SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
  WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models);
  GET DIAGNOSTICS queued=ROW_COUNT;
  checkpoint.device_id:=selected[roots];checkpoint.cursor_set:=true;
 END IF;
 UPDATE public.readmodel_content_coverage c SET device_id=checkpoint.device_id,cursor_set=checkpoint.cursor_set,completed=enqueue_content_day.completed
 WHERE c.organization_id=tenant AND c.day=checkpoint.day;
 RETURN NEXT;
END $content_backfill$;

CREATE OR REPLACE FUNCTION public.next_content_day(tenant uuid) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $content_next$
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM public.require_content_envelope_producer();
 RETURN(SELECT d.at FROM generate_series(0,2) n(i)
 CROSS JOIN LATERAL(SELECT date_trunc('day',statement_timestamp(),'UTC')-n.i*interval '24 hours' AS at) d
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_content_coverage c WHERE c.organization_id=tenant AND c.day=(d.at AT TIME ZONE 'UTC')::date AND c.completed)
 ORDER BY d.at DESC LIMIT 1);
END $content_next$;

CREATE OR REPLACE FUNCTION public.purge_content_envelopes(tenant uuid,maximum integer) RETURNS integer
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off SET TimeZone='UTC' AS $content_purge$
DECLARE amount integer;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 IF maximum NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid content envelope purge bound' USING ERRCODE='22023'; END IF;
 WITH doomed AS MATERIALIZED(SELECT device_id,bucket_start FROM public.readmodel_content_hours WHERE organization_id=tenant
  AND bucket_start<=date_trunc('hour',statement_timestamp(),'UTC')-interval '27 hours'
  ORDER BY bucket_start,device_id LIMIT maximum FOR UPDATE SKIP LOCKED)
 DELETE FROM public.readmodel_content_hours h USING doomed d WHERE h.organization_id=tenant AND h.device_id=d.device_id AND h.bucket_start=d.bucket_start;
 GET DIAGNOSTICS amount=ROW_COUNT;
 DELETE FROM public.readmodel_content_coverage WHERE organization_id=tenant AND day<(statement_timestamp() AT TIME ZONE 'UTC')::date-2;
 RETURN amount;
END $content_purge$;
REVOKE ALL ON FUNCTION public.require_content_envelope_producer(),public.content_hour_empty(uuid,uuid,timestamptz),
 public.publish_content_hours(uuid,uuid[],timestamptz[]),public.enqueue_content_day(uuid,timestamptz,integer),
 public.next_content_day(uuid),public.purge_content_envelopes(uuid,integer) FROM PUBLIC;
