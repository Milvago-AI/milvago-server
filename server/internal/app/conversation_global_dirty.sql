-- A reader replaces whole dirty days, including deleted keys and correlation
-- moves. Seek one marker per day instead of DISTINCT over every queued hour.
-- This private primitive neither certifies coverage nor authorizes source data.
-- The owner upgrade builds and attaches leaves concurrently before this
-- initializer runs. Never recurse into a populated work table here.

CREATE OR REPLACE FUNCTION public.conversation_global_dirty_days(tenant uuid,device_key uuid)
RETURNS timestamptz[] LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $days$
DECLARE days timestamptz[]:=ARRAY[]::timestamptz[]; next_at timestamptz:='-infinity';
 found_day timestamptz; active_phase text; retired_day timestamptz; attempt integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation dirty scope mismatch';
 END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR NOT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='relation'
 AND relation='public.shadow_events'::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation read requires its source pin and a fresh statement snapshot';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM public.devices WHERE organization_id=tenant AND id=device_key) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation dirty device unavailable';
 END IF;
 SELECT e.phase,e.retiring_day INTO active_phase,retired_day FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 -- Only committed state has already subtracted the physically removed day.
 -- Preparing still describes the old retained source visible to readers.
 IF active_phase='committed' AND (retired_day IS NULL
 OR to_regclass(format('milvago_storage.shadow_events_d%s',to_char(retired_day AT TIME ZONE 'UTC','YYYYMMDD'))) IS NOT NULL
 OR to_regclass(format('milvago_storage.shadow_content_d%s',to_char(retired_day AT TIME ZONE 'UTC','YYYYMMDD'))) IS NOT NULL) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation read has an incomplete physical retirement';
 END IF;
 -- At most 33 real days plus one committed exclusion are examined. The
 -- complete primary key bounds each selected day to at most 24 queue markers.
 FOR attempt IN 1..34 LOOP
  SELECT date_trunc('day',w.bucket_start,'UTC') INTO found_day FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.device_id=device_key AND w.device_scoped
  AND w.family='shadow' AND (w.dirty_models&2)=2 AND w.bucket_start>=next_at
  ORDER BY w.bucket_start LIMIT 1;
  IF NOT FOUND THEN RETURN days; END IF;
  IF NOT isfinite(found_day) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation dirty marker has a nonfinite day';
  END IF;
  IF active_phase IS DISTINCT FROM 'committed' OR found_day IS DISTINCT FROM retired_day THEN
   days:=array_append(days,found_day);
   IF cardinality(days)>32 THEN
    RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation overlay exceeds its dirty-day bound';
   END IF;
  END IF;
  next_at:=found_day+interval '24 hours';
 END LOOP;
 RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation dirty enumeration did not converge';
END $days$;
REVOKE ALL ON FUNCTION public.conversation_global_dirty_days(uuid,uuid) FROM PUBLIC;

-- Clean hours already agree with source in this statement snapshot: publication
-- and ACK commit atomically, while every source mutation marks its own hour.
-- Replacing dirty hours plus unchanged clean hours reconstructs complete days.
CREATE OR REPLACE FUNCTION public.conversation_global_dirty_hours(tenant uuid,device_key uuid)
RETURNS timestamptz[] LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $hours$
DECLARE days timestamptz[]; hours timestamptz[];
BEGIN
 days:=public.conversation_global_dirty_days(tenant,device_key);
 IF cardinality(days)=0 THEN RETURN ARRAY[]::timestamptz[]; END IF;
 SELECT coalesce(array_agg(w.bucket_start ORDER BY w.bucket_start),ARRAY[]::timestamptz[]) INTO hours
 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_id=device_key AND w.device_scoped
 AND w.family='shadow' AND (w.dirty_models&2)=2
 AND w.bucket_start>=days[1] AND w.bucket_start<days[cardinality(days)]+interval '24 hours'
 AND date_trunc('day',w.bucket_start,'UTC')=ANY(days);
 IF cardinality(hours)>768 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation overlay exceeds its hourly bound';
 END IF;
 RETURN hours;
END $hours$;
REVOKE ALL ON FUNCTION public.conversation_global_dirty_hours(uuid,uuid) FROM PUBLIC;
