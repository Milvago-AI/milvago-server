-- Private eligibility is shared by device and platform aggregates. A dirty
-- provider/hour contributes retained facts exactly once, even if another
-- provider in the same hour or UTC day has a usable summary.
CREATE OR REPLACE FUNCTION public.read_presence_fragments(tenant uuid,host text,requested_from timestamptz,requested_to timestamptz)
RETURNS TABLE(device_id uuid,provider text,bucket_start timestamptz,window_end timestamptz,grain text,
 visits bigint,blocked bigint,first_seen timestamptz,last_seen timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER ROWS 8000 SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $fragments$
DECLARE lower_bound timestamptz; upper_bound timestamptz; days integer; source_present boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN; END IF;
 IF NOT isfinite(requested_from) OR NOT isfinite(requested_to) OR requested_to<=requested_from
  OR requested_to-requested_from>interval '31 days' OR length(host)>253 THEN
  RAISE EXCEPTION 'invalid interactive presence window' USING ERRCODE='22023';
 END IF;
 SELECT s.retention_days INTO STRICT days FROM public.settings s WHERE s.organization_id=tenant;
 lower_bound:=greatest(requested_from,statement_timestamp()-days*interval '24 hours');
 upper_bound:=requested_to;
 IF lower_bound>=upper_bound THEN RETURN; END IF;
 -- A new or sparse tenant must not plan the complete hybrid join for every
 -- empty day, once per publication. Positive day headers preserve the model-
 -- only path; otherwise a typed, indexed source probe also catches late facts
 -- whose dirty hour has not acquired a day header yet.
 IF NOT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets b WHERE b.organization_id=tenant
  AND b.bucket_start<upper_bound AND b.bucket_start>lower_bound-interval '24 hours' AND b.source_events>0) THEN
  EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.shadow_events e WHERE e.organization_id=$1 AND e.detector=''presence''
   AND e.occurred_at>=$2 AND e.occurred_at<$3)' INTO source_present USING tenant,lower_bound,upper_bound;
  IF NOT source_present THEN RETURN; END IF;
 END IF;
 -- A certified, complete UTC day needs neither the hybrid join nor its raw
 -- partition plans. Keep this decision in the same stable statement snapshot
 -- as the returned rows: a committed late write makes the day dirty atomically.
 IF lower_bound=date_trunc('day',lower_bound,'UTC') AND upper_bound=lower_bound+interval '24 hours'
  AND EXISTS(SELECT 1 FROM public.readmodel_backfills c WHERE c.organization_id=tenant
   AND c.model='presence_v2' AND c.completed AND c.day=(lower_bound AT TIME ZONE 'UTC')::date)
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=tenant AND w.device_scoped AND w.family='shadow' AND (w.dirty_models&1)<>0
   AND w.bucket_start>=lower_bound AND w.bucket_start<upper_bound)
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_day_buckets b WHERE b.organization_id=tenant AND b.bucket_start=lower_bound
   AND (b.retention_days<>days OR b.valid_until<=statement_timestamp()))
  AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_days h WHERE h.organization_id=tenant AND h.bucket_start=lower_bound
   AND (host='' OR h.provider=host) AND (h.first_seen<lower_bound OR h.last_seen>=upper_bound)) THEN
  RETURN QUERY SELECT h.device_id,h.provider,h.bucket_start,upper_bound,'day'::text,h.visits,h.blocked,h.first_seen,h.last_seen
  FROM public.readmodel_presence_days h JOIN public.readmodel_presence_day_buckets b
   ON (b.organization_id,b.device_id,b.bucket_start)=(h.organization_id,h.device_id,h.bucket_start)
  WHERE h.organization_id=tenant AND h.bucket_start=lower_bound AND (host='' OR h.provider=host);
  RETURN;
 END IF;
 RETURN QUERY WITH coverage AS MATERIALIZED (
  SELECT b.day FROM public.readmodel_backfills b WHERE b.organization_id=tenant AND b.model='presence_v2' AND b.completed
  AND b.day>=(lower_bound AT TIME ZONE 'UTC')::date AND b.day<=(upper_bound AT TIME ZONE 'UTC')::date
 ), dirty_markers AS MATERIALIZED (
  SELECT w.device_id,w.bucket_start,date_trunc('day',w.bucket_start,'UTC') AS bucket_day FROM public.readmodel_work w
  WHERE w.organization_id=tenant AND w.device_scoped AND w.family='shadow' AND (w.dirty_models&1)<>0
   AND w.bucket_start>=date_trunc('day',lower_bound,'UTC')
   AND w.bucket_start<date_trunc('day',upper_bound,'UTC')+interval '24 hours'
 ), dirty_days AS MATERIALIZED (
  SELECT DISTINCT w.device_id,w.bucket_day AS bucket_start FROM dirty_markers w
 ), day_headers AS NOT MATERIALIZED (
  SELECT b.organization_id,b.device_id,b.bucket_start,b.retention_days<>days OR b.valid_until<=statement_timestamp() invalid,
   NOT EXISTS(SELECT 1 FROM dirty_days w WHERE w.device_id=b.device_id AND w.bucket_start=b.bucket_start) clean
  FROM public.readmodel_presence_day_buckets b
  WHERE b.organization_id=tenant AND b.bucket_start<upper_bound AND b.bucket_start>lower_bound-interval '24 hours'
   AND EXISTS(SELECT 1 FROM coverage c WHERE c.day=(b.bucket_start AT TIME ZONE 'UTC')::date)
 ), day_rows AS MATERIALIZED (
  SELECT b.device_id,b.bucket_start,b.invalid,h.provider,h.visits,h.blocked,h.first_seen,h.last_seen,
   NOT b.invalid AND b.clean AND h.provider IS NOT NULL AND h.first_seen>=lower_bound AND h.last_seen<upper_bound usable
  FROM day_headers b LEFT JOIN public.readmodel_presence_days h
   ON h.organization_id=b.organization_id AND h.device_id=b.device_id AND h.bucket_start=b.bucket_start AND (host='' OR h.provider=host)
    AND h.bucket_start<upper_bound AND h.bucket_start>lower_bound-interval '24 hours'
 ), clean_days AS NOT MATERIALIZED (
  SELECT d.device_id,d.provider,d.bucket_start,d.visits,d.blocked,d.first_seen,d.last_seen FROM day_rows d WHERE d.usable
 ), fallback_days AS MATERIALIZED (
  -- Classify each row once. Anti-joining the large materialized clean_days
  -- result for every candidate day can degrade quadratically with stale stats.
  SELECT d.device_id,d.bucket_start FROM day_rows d WHERE (d.invalid OR d.provider IS NOT NULL) AND NOT d.usable
  UNION
  SELECT w.device_id,w.bucket_start FROM dirty_days w
  WHERE w.bucket_start<upper_bound AND w.bucket_start+interval '24 hours'>lower_bound
  AND EXISTS(SELECT 1 FROM coverage c WHERE c.day=(w.bucket_start AT TIME ZONE 'UTC')::date)
 ), dirty_hours AS MATERIALIZED (
  SELECT w.device_id,w.bucket_start FROM dirty_markers w JOIN fallback_days f
   ON f.device_id=w.device_id AND f.bucket_start=w.bucket_day
  WHERE w.bucket_start<upper_bound AND w.bucket_start>lower_bound-interval '1 hour'
 ), clean_hours AS MATERIALIZED (
  SELECT h.device_id,h.provider,h.bucket_start,h.visits,h.blocked,h.first_seen,h.last_seen
  FROM fallback_days f CROSS JOIN LATERAL (
   SELECT h.device_id,h.provider,h.bucket_start,h.visits,h.blocked,h.first_seen,h.last_seen
   FROM public.readmodel_presence_hours h JOIN public.readmodel_presence_buckets b
    ON (b.organization_id,b.device_id,b.bucket_start)=(h.organization_id,h.device_id,h.bucket_start)
   WHERE h.organization_id=tenant AND (host='' OR h.provider=host)
   AND h.device_id=f.device_id AND h.bucket_start>=f.bucket_start AND h.bucket_start<f.bucket_start+interval '24 hours'
   AND h.bucket_start<upper_bound AND h.bucket_start>lower_bound-interval '1 hour'
   AND b.retention_days=days AND b.valid_until>statement_timestamp()
   AND h.first_seen>=lower_bound AND h.last_seen<upper_bound
   OFFSET 0) h
  -- Compare the shared clean set once, outside the per-device lateral plan.
  -- Keeping this inside would rescan every clean day for each fallback device.
  WHERE NOT EXISTS(SELECT 1 FROM dirty_hours w WHERE (w.device_id,w.bucket_start)=(h.device_id,h.bucket_start))
  AND NOT EXISTS(SELECT 1 FROM clean_days d WHERE d.device_id=h.device_id AND d.provider=h.provider AND d.bucket_start=f.bucket_start)
 ), dirty AS MATERIALIZED (
  SELECT w.device_id,w.bucket_start FROM dirty_hours w
  UNION
  SELECT b.device_id,b.bucket_start FROM fallback_days f CROSS JOIN LATERAL (
   SELECT b.device_id,b.bucket_start FROM public.readmodel_presence_buckets b
   LEFT JOIN public.readmodel_presence_hours h ON (h.organization_id,h.device_id,h.bucket_start)=(b.organization_id,b.device_id,b.bucket_start) AND (host='' OR h.provider=host)
   WHERE b.organization_id=tenant AND b.device_id=f.device_id
   AND b.bucket_start>=f.bucket_start AND b.bucket_start<f.bucket_start+interval '24 hours'
   AND b.bucket_start<upper_bound AND b.bucket_start>lower_bound-interval '1 hour'
   AND (b.retention_days<>days OR b.valid_until<=statement_timestamp() OR h.first_seen<lower_bound OR h.last_seen>=upper_bound)
   OFFSET 0) b
 ), raw_dirty AS MATERIALIZED (
  -- A stale leaf estimate can pick a time-only index for each dirty device.
  -- Keep point reads for small queues, but join a large dirty set to retained
  -- facts once instead of repeatedly filtering other devices' source rows.
  SELECT k.device_id,k.bucket_start,raw.provider,raw.visits,raw.blocked,raw.first_seen,raw.last_seen
  FROM dirty k CROSS JOIN LATERAL (
   SELECT e.provider,count(*)::bigint visits,count(*) FILTER(WHERE e.action='blocked')::bigint blocked,min(e.occurred_at) first_seen,max(e.occurred_at) last_seen
   FROM public.shadow_events e WHERE e.organization_id=tenant AND e.device_id=k.device_id AND (host='' OR e.provider=host) AND e.detector='presence'
   AND e.occurred_at>=lower_bound AND e.occurred_at<upper_bound AND e.occurred_at>=k.bucket_start AND e.occurred_at<k.bucket_start+interval '1 hour'
   GROUP BY e.provider OFFSET 0) raw
  WHERE (SELECT count(*) FROM dirty)<=256
  UNION ALL
  SELECT k.device_id,k.bucket_start,e.provider,count(*)::bigint,count(*) FILTER(WHERE e.action='blocked')::bigint,min(e.occurred_at),max(e.occurred_at)
  FROM public.shadow_events e JOIN dirty k ON k.device_id=e.device_id AND k.bucket_start=date_trunc('hour',e.occurred_at,'UTC')
  WHERE (SELECT count(*) FROM dirty)>256 AND e.organization_id=tenant AND (host='' OR e.provider=host) AND e.detector='presence'
   AND e.occurred_at>=lower_bound AND e.occurred_at<upper_bound
   AND e.occurred_at>=(SELECT min(d.bucket_start) FROM dirty d)
   AND e.occurred_at<(SELECT max(d.bucket_start)+interval '1 hour' FROM dirty d)
   AND e.occurred_at>=k.bucket_start AND e.occurred_at<k.bucket_start+interval '1 hour'
  GROUP BY k.device_id,k.bucket_start,e.provider
 ), missing AS MATERIALIZED (
  SELECT d.day FROM generate_series(date_trunc('day',lower_bound,'UTC'),date_trunc('day',upper_bound,'UTC'),interval '24 hours') d(day)
  WHERE d.day<upper_bound AND NOT EXISTS(SELECT 1 FROM coverage c WHERE c.day=(d.day AT TIME ZONE 'UTC')::date)
 )
 SELECT d.device_id,d.provider,d.bucket_start,d.bucket_start+interval '24 hours','day'::text,d.visits,d.blocked,d.first_seen,d.last_seen FROM clean_days d
 UNION ALL
 SELECT h.device_id,h.provider,h.bucket_start,h.bucket_start+interval '1 hour','hour'::text,h.visits,h.blocked,h.first_seen,h.last_seen FROM clean_hours h
 UNION ALL
 SELECT r.device_id,r.provider,r.bucket_start,r.bucket_start+interval '1 hour','raw'::text,r.visits,r.blocked,r.first_seen,r.last_seen
 FROM raw_dirty r
 WHERE NOT EXISTS(SELECT 1 FROM clean_hours h WHERE h.device_id=r.device_id AND h.bucket_start=r.bucket_start AND h.provider=r.provider)
  AND NOT EXISTS(SELECT 1 FROM clean_days d WHERE d.device_id=r.device_id AND d.bucket_start=date_trunc('day',r.bucket_start,'UTC') AND d.provider=r.provider)
 UNION ALL
 SELECT raw.device_id,raw.provider,m.day,m.day+interval '24 hours','raw'::text,raw.visits,raw.blocked,raw.first_seen,raw.last_seen
 FROM missing m CROSS JOIN LATERAL (
  SELECT e.device_id,e.provider,count(*)::bigint visits,count(*) FILTER(WHERE e.action='blocked')::bigint blocked,min(e.occurred_at) first_seen,max(e.occurred_at) last_seen
  FROM public.shadow_events e WHERE e.organization_id=tenant AND (host='' OR e.provider=host) AND e.detector='presence'
  AND e.occurred_at>=lower_bound AND e.occurred_at<upper_bound AND e.occurred_at>=m.day AND e.occurred_at<m.day+interval '24 hours'
  GROUP BY e.device_id,e.provider OFFSET 0) raw;
END $fragments$;
REVOKE ALL ON FUNCTION public.read_presence_fragments(uuid,text,timestamptz,timestamptz) FROM PUBLIC;
