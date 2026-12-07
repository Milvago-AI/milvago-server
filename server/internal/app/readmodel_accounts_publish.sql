-- Keys stay inside PostgreSQL. Even the restricted publisher receives no key
-- rows or key-bearing uniqueness errors from concurrent publication calls.
CREATE OR REPLACE FUNCTION public.rebuild_presence_account_hours(tenant uuid,device_keys uuid[],bucket_starts timestamptz[],identity_days integer)
RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto SET jit=off AS $hours$
DECLARE source_day timestamptz; source_end timestamptz; data_days integer; identity_cutoff timestamptz; data_cutoff timestamptz;
 active_devices uuid[]; active_buckets timestamptz[]; source_headers integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF array_ndims(device_keys)<>1 OR array_ndims(bucket_starts)<>1 OR array_lower(device_keys,1)<>1 OR array_lower(bucket_starts,1)<>1
  OR cardinality(device_keys) NOT BETWEEN 1 AND 64 OR cardinality(device_keys)<>cardinality(bucket_starts)
  OR identity_days NOT BETWEEN 7 AND 1095 THEN RAISE EXCEPTION 'invalid account publication batch' USING ERRCODE='22023'; END IF;
 source_day:=date_trunc('day',bucket_starts[1],'UTC');
 -- timestamptz + interval is STABLE: leave no arithmetic expression on the
 -- scalar partition bounds, or future leaves are opened before runtime pruning.
 source_end:=source_day+interval '24 hours';
 IF EXISTS(SELECT 1 FROM unnest(device_keys,bucket_starts) b(device,bucket) WHERE b.device IS NULL OR b.bucket IS NULL
  OR NOT isfinite(b.bucket) OR b.bucket<>date_trunc('hour',b.bucket,'UTC') OR date_trunc('day',b.bucket,'UTC')<>source_day)
  OR (SELECT count(DISTINCT (b.device,b.bucket)) FROM unnest(device_keys,bucket_starts) b(device,bucket))<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'invalid account publication scope' USING ERRCODE='22023';
 END IF;
 SELECT array_agg(b.device ORDER BY b.device,b.bucket) FILTER(WHERE h.source_events>0),
  array_agg(b.bucket ORDER BY b.device,b.bucket) FILTER(WHERE h.source_events>0),count(*)::integer
 INTO active_devices,active_buckets,source_headers
 FROM unnest(device_keys,bucket_starts) b(device,bucket) JOIN public.readmodel_presence_buckets h
 ON h.organization_id=tenant AND h.device_id=b.device AND h.bucket_start=b.bucket;
 IF source_headers<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'account source headers are incomplete' USING ERRCODE='22023';
 END IF;
 -- Empty presence counts need no private identity header. Remove an earlier
 -- set too when deletion/reclassification removes the last presence fact.
 DELETE FROM public.readmodel_presence_account_buckets h USING unnest(device_keys,bucket_starts) b(device,bucket),public.readmodel_presence_buckets s
 WHERE h.organization_id=tenant AND h.device_id=b.device AND h.bucket_start=b.bucket
 AND s.organization_id=tenant AND s.device_id=b.device AND s.bucket_start=b.bucket AND s.source_events=0;
 IF active_devices IS NULL THEN RETURN; END IF;
 device_keys:=active_devices; bucket_starts:=active_buckets;
 SELECT s.retention_days INTO STRICT data_days FROM public.settings s WHERE s.organization_id=tenant;
 identity_cutoff:=public.effective_identity_read_cutoff(tenant,statement_timestamp()-identity_days*interval '24 hours');
 data_cutoff:=statement_timestamp()-data_days*interval '24 hours';
 INSERT INTO public.readmodel_presence_account_buckets(organization_id,device_id,bucket_start,identity_days,built_at,valid_until)
 SELECT tenant,b.device,b.bucket,identity_days,clock_timestamp(),'-infinity' FROM unnest(device_keys,bucket_starts) b(device,bucket) ORDER BY b.device,b.bucket
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=readmodel_presence_account_buckets.built_at WHERE false;
 DELETE FROM public.readmodel_presence_account_hours h USING unnest(device_keys,bucket_starts) b(device,bucket)
 WHERE h.organization_id=tenant AND h.device_id=b.device AND h.bucket_start=b.bucket;
 -- Only the temporal source statement needs a fresh parameter-specific plan.
 -- Private hash models have sixteen fixed leaves: replan/FK costs otherwise
 -- dominate small live batches without improving their partition selection.
 EXECUTE $source$
 INSERT INTO public.readmodel_presence_account_hours(organization_id,device_id,bucket_start,provider,user_key,last_seen)
 SELECT $1,b.device,b.bucket,e.provider,e.user_key,max(e.occurred_at) FROM unnest($2::uuid[],$3::timestamptz[]) b(device,bucket)
 CROSS JOIN LATERAL (SELECT e.provider,e.user_key,e.occurred_at FROM public.shadow_events e
  WHERE e.organization_id=$1 AND e.device_id=b.device AND e.detector='presence' AND e.user_key<>''
  AND e.occurred_at>=$6 AND e.occurred_at<$7
  AND e.occurred_at>=b.bucket AND e.occurred_at<b.bucket+interval '1 hour'
  AND e.occurred_at>=$4 AND e.occurred_at>=$5 OFFSET 0) e
 GROUP BY b.device,b.bucket,e.provider,e.user_key
 $source$ USING tenant,device_keys,bucket_starts,identity_cutoff,data_cutoff,source_day,source_end;
 UPDATE public.readmodel_presence_account_buckets h SET identity_days=rebuild_presence_account_hours.identity_days,built_at=clock_timestamp(),
 valid_until=(SELECT coalesce(min(a.last_seen)+rebuild_presence_account_hours.identity_days*interval '24 hours','infinity'::timestamptz)
  FROM public.readmodel_presence_account_hours a WHERE a.organization_id=tenant AND a.device_id=h.device_id AND a.bucket_start=h.bucket_start)
 FROM unnest(device_keys,bucket_starts) b(device,bucket) WHERE h.organization_id=tenant AND h.device_id=b.device AND h.bucket_start=b.bucket;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private account hour publication failed' USING ERRCODE=SQLSTATE;
END $hours$;

CREATE OR REPLACE FUNCTION public.rebuild_presence_account_days(tenant uuid,device_keys uuid[],day_start timestamptz,identity_days integer)
RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto SET jit=off AS $days$
DECLARE active_devices uuid[]; source_headers integer;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF array_ndims(device_keys)<>1 OR array_lower(device_keys,1)<>1 OR cardinality(device_keys) NOT BETWEEN 1 AND 64 OR identity_days NOT BETWEEN 7 AND 1095
  OR NOT isfinite(day_start) OR day_start<>date_trunc('day',day_start,'UTC')
  OR EXISTS(SELECT 1 FROM unnest(device_keys) d(device) WHERE d.device IS NULL)
  OR (SELECT count(DISTINCT d.device) FROM unnest(device_keys) d(device))<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'invalid account day publication scope' USING ERRCODE='22023';
 END IF;
 SELECT array_agg(d.device ORDER BY d.device) FILTER(WHERE h.source_events>0),count(*)::integer INTO active_devices,source_headers
 FROM unnest(device_keys) d(device) JOIN public.readmodel_presence_day_buckets h
 ON h.organization_id=tenant AND h.device_id=d.device AND h.bucket_start=day_start;
 IF source_headers<>cardinality(device_keys) THEN
  RAISE EXCEPTION 'account day source headers are incomplete' USING ERRCODE='22023';
 END IF;
 DELETE FROM public.readmodel_presence_account_day_buckets h USING unnest(device_keys) d(device),public.readmodel_presence_day_buckets s
 WHERE h.organization_id=tenant AND h.device_id=d.device AND h.bucket_start=day_start
 AND s.organization_id=tenant AND s.device_id=d.device AND s.bucket_start=day_start AND s.source_events=0;
 IF active_devices IS NULL THEN RETURN; END IF;
 device_keys:=active_devices;
 INSERT INTO public.readmodel_presence_account_day_buckets(organization_id,device_id,bucket_start,identity_days,built_at,valid_until)
 SELECT tenant,d.device,day_start,identity_days,clock_timestamp(),'-infinity' FROM unnest(device_keys) d(device) ORDER BY d.device
 ON CONFLICT(organization_id,device_id,bucket_start) DO UPDATE SET built_at=readmodel_presence_account_day_buckets.built_at WHERE false;
 DELETE FROM public.readmodel_presence_account_days a WHERE a.organization_id=tenant AND a.device_id=ANY(device_keys) AND a.bucket_start=day_start;
 INSERT INTO public.readmodel_presence_account_days(organization_id,device_id,bucket_start,provider,user_key,last_seen)
 SELECT tenant,d.device,day_start,a.provider,a.user_key,max(a.last_seen) FROM unnest(device_keys) d(device)
 CROSS JOIN LATERAL (SELECT a.provider,a.user_key,a.last_seen FROM public.readmodel_presence_account_hours a
  WHERE a.organization_id=tenant AND a.device_id=d.device AND a.bucket_start>=day_start AND a.bucket_start<day_start+interval '24 hours' OFFSET 0) a
 GROUP BY d.device,a.provider,a.user_key;
 UPDATE public.readmodel_presence_account_day_buckets b SET identity_days=rebuild_presence_account_days.identity_days,built_at=clock_timestamp(),
 valid_until=(SELECT coalesce(min(CASE WHEN h.identity_days=rebuild_presence_account_days.identity_days THEN h.valid_until ELSE '-infinity'::timestamptz END),'infinity'::timestamptz)
  FROM public.readmodel_presence_account_buckets h WHERE h.organization_id=tenant AND h.device_id=b.device_id AND h.bucket_start>=day_start AND h.bucket_start<day_start+interval '24 hours')
 WHERE b.organization_id=tenant AND b.device_id=ANY(device_keys) AND b.bucket_start=day_start;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private account day publication failed' USING ERRCODE=SQLSTATE;
END $days$;
REVOKE ALL ON FUNCTION public.rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer),public.rebuild_presence_account_days(uuid,uuid[],timestamptz,integer) FROM PUBLIC;
