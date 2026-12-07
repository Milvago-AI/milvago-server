CREATE TABLE IF NOT EXISTS public.health_projection_backfills (
 organization_id uuid NOT NULL REFERENCES public.organizations ON DELETE CASCADE,
 day date NOT NULL CHECK(isfinite(day)),
 device_id uuid NOT NULL,
 report_id uuid NOT NULL,
 received_at timestamptz NOT NULL CHECK(isfinite(received_at)),
 cursor_set boolean NOT NULL,
 complete boolean NOT NULL,
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 PRIMARY KEY(organization_id,day),
 CHECK(NOT cursor_set OR (received_at>=day::timestamp AT TIME ZONE 'UTC' AND received_at<(day+1)::timestamp AT TIME ZONE 'UTC'))
);
ALTER TABLE public.health_projection_backfills ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_projection_backfills FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON public.health_projection_backfills;
CREATE POLICY tenant ON public.health_projection_backfills
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.health_projection_backfills FROM PUBLIC;

-- This cursor enumerates physical report keys, not payloads or observations.
-- Coverage remains separate: a completed cursor never acknowledges dirty hours.
CREATE OR REPLACE FUNCTION public.enqueue_health_projection_backfill(tenant uuid,requested_day date,maximum integer)
RETURNS TABLE(reports integer,complete boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET timezone='UTC' ROWS 1 AS $backfill$
DECLARE cursor_row public.health_projection_backfills%ROWTYPE; keys jsonb; last_key jsonb;
 from_at timestamptz; to_at timestamptz; devices uuid[]; locked integer;
BEGIN
 IF maximum NOT BETWEEN 1 AND 32 OR NOT isfinite(requested_day) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid health backfill batch';
 END IF;
 from_at:=requested_day::timestamp AT TIME ZONE 'UTC';
 to_at:=(requested_day+1)::timestamp AT TIME ZONE 'UTC';
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='health backfill organization unavailable'; END IF;
 LOCK TABLE ONLY public.detector_health IN ROW EXCLUSIVE MODE NOWAIT;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_hour_fence'
 AND tgfoid='public.queue_health_projection_hour()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=31
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_report_queue'
 AND tgfoid='public.queue_health_projection_report()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=29
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='queue_readmodel_change' AND NOT tgisinternal) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health backfill producer is unavailable';
 END IF;
 INSERT INTO public.health_projection_backfills(organization_id,day,device_id,report_id,received_at,cursor_set,complete,updated_at)
 VALUES(tenant,requested_day,'00000000-0000-0000-0000-000000000000','00000000-0000-0000-0000-000000000000','1970-01-01Z',false,false,clock_timestamp())
 ON CONFLICT DO NOTHING;
 SELECT * INTO STRICT cursor_row FROM public.health_projection_backfills WHERE organization_id=tenant AND day=requested_day FOR UPDATE NOWAIT;
 reports:=0;complete:=cursor_row.complete;
 IF complete THEN RETURN NEXT; RETURN; END IF;
 IF cursor_row.cursor_set THEN
  WITH page AS MATERIALIZED (
  SELECT device_id,id,received_at FROM public.detector_health WHERE organization_id=tenant
  AND received_at>=from_at AND received_at<to_at
  AND (device_id,id,received_at)>(cursor_row.device_id,cursor_row.report_id,cursor_row.received_at)
  ORDER BY device_id,id,received_at LIMIT maximum)
  SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',id,'at',received_at) ORDER BY device_id,id,received_at),'[]') INTO reports,keys FROM page;
 ELSE
  WITH page AS MATERIALIZED (
  SELECT device_id,id,received_at FROM public.detector_health WHERE organization_id=tenant
  AND received_at>=from_at AND received_at<to_at ORDER BY device_id,id,received_at LIMIT maximum)
  SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',id,'at',received_at) ORDER BY device_id,id,received_at),'[]') INTO reports,keys FROM page;
 END IF;
 IF pg_column_size(keys)>16384 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='health backfill keys exceeded their byte bound'; END IF;
 IF reports=0 THEN
  UPDATE public.health_projection_backfills SET complete=true,updated_at=clock_timestamp() WHERE organization_id=tenant AND day=requested_day;
  complete:=true;RETURN NEXT;RETURN;
 END IF;
 SELECT array_agg(DISTINCT k.device ORDER BY k.device) INTO devices FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz);
 SELECT count(*) INTO locked FROM public.readmodel_lock_devices(tenant,devices,false);
 IF locked<>cardinality(devices) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='health backfill devices changed'; END IF;
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT DISTINCT tenant,k.device,true,'health',date_trunc('hour',k.at,'UTC'),3
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz) ORDER BY k.device,date_trunc('hour',k.at,'UTC')
 ON CONFLICT ON CONSTRAINT readmodel_work_pkey DO UPDATE SET dirty_models=readmodel_work.dirty_models | excluded.dirty_models
 WHERE readmodel_work.dirty_models<>(readmodel_work.dirty_models | excluded.dirty_models);
 INSERT INTO public.health_projection_work(organization_id,device_id,report_id,received_at,bucket_start,queued_at)
 SELECT tenant,k.device,k.id,k.at,date_trunc('hour',k.at,'UTC'),clock_timestamp()
 FROM jsonb_to_recordset(keys) k(device uuid,id uuid,at timestamptz) ORDER BY k.device,k.id,k.at ON CONFLICT DO NOTHING;
 last_key:=keys->(reports-1);
 UPDATE public.health_projection_backfills SET device_id=(last_key->>'device')::uuid,report_id=(last_key->>'id')::uuid,
 received_at=(last_key->>'at')::timestamptz,cursor_set=true,updated_at=clock_timestamp()
 WHERE organization_id=tenant AND day=requested_day;
 RETURN NEXT;
END $backfill$;
REVOKE ALL ON FUNCTION public.enqueue_health_projection_backfill(uuid,date,integer) FROM PUBLIC;
