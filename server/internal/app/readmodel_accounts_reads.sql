-- Private expiry accompanies the exact aggregate; opaque keys never leave it.
CREATE OR REPLACE FUNCTION public.read_presence_platform_state(tenant uuid,requested_from timestamptz,requested_to timestamptz,identity_days integer,min_devices integer,excluded text[])
RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz,valid_until timestamptz,device_last_seen timestamptz,account_last_seen timestamptz,expiration_schedule jsonb)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan
 SET enable_nestloop=off SET enable_sort=off SET jit=off SET timezone='UTC' AS $state$
DECLARE lower_bound timestamptz; upper_bound timestamptz; identity_cutoff timestamptz; data_days integer; window_width interval; identity_width interval; schedule_end timestamptz;
 history_build uuid; today timestamptz:=date_trunc('day',statement_timestamp(),'UTC'); full_from timestamptz;
 history_days timestamptz[];
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN RETURN; END IF;
 IF identity_days NOT BETWEEN 7 AND 1095 OR min_devices NOT BETWEEN 0 AND 100 THEN
  RAISE EXCEPTION 'invalid presence aggregate scope' USING ERRCODE='22023';
 END IF;
 IF NOT isfinite(requested_from) OR NOT isfinite(requested_to) OR requested_to<=requested_from
  OR requested_to-requested_from>interval '31 days' THEN
  RAISE EXCEPTION 'invalid interactive presence window' USING ERRCODE='22023';
 END IF;
 SELECT s.retention_days INTO STRICT data_days FROM public.settings s WHERE s.organization_id=tenant;
 lower_bound:=greatest(requested_from,statement_timestamp()-data_days*interval '24 hours');
 upper_bound:=requested_to;
 IF lower_bound>=upper_bound THEN RETURN; END IF;
 window_width:=upper_bound-lower_bound;
 identity_width:=least(window_width,identity_days*interval '24 hours');
 schedule_end:=least(upper_bound,statement_timestamp()+interval '24 hours')+interval '4 seconds';
 identity_cutoff:=greatest(statement_timestamp()-identity_days*interval '24 hours',
  coalesce(nullif(current_setting('milvago.identity_retained_after',true),''),'infinity')::timestamptz);
 identity_cutoff:=public.effective_identity_read_cutoff(tenant,identity_cutoff);
 -- Only the canonical current window has the same two edges as this base.
 -- Private history keys retain exact last_seen timestamps: a stronger identity
 -- cutoff can filter them without reconstructing all business days.
 IF upper_bound=statement_timestamp() AND lower_bound=upper_bound-least(31,data_days)*interval '24 hours' THEN
  history_build:=public.current_presence_history(tenant,data_days,identity_days);
 END IF;
 IF history_build IS NOT NULL THEN
  history_days:=ARRAY[date_trunc('day',lower_bound,'UTC'),today];
  IF identity_cutoff<>'infinity'::timestamptz AND identity_days<least(31,data_days) AND identity_cutoff<today-(identity_days-1)*interval '24 hours' THEN
   history_days:=array_append(history_days,date_trunc('day',identity_cutoff,'UTC'));
  END IF;
 END IF;
 full_from:=today-(least(31,data_days)-1)*interval '24 hours';
 RETURN QUERY WITH fragments AS MATERIALIZED (
  SELECT r.device_id,r.provider,full_from bucket_start,today window_end,'base'::text grain,r.visits,r.blocked,r.first_seen,r.last_seen,true accounts_ready
  FROM public.readmodel_presence_history_rows r WHERE history_build IS NOT NULL AND r.organization_id=tenant AND r.build=history_build AND r.provider<>ALL(excluded)
  UNION ALL
  -- Each helper tuplestore holds one UTC day, rather than a second materialized
  -- copy of the entire month. Only the outer shared set spans the full window.
  SELECT f.*,CASE WHEN identity_cutoff='infinity'::timestamptz THEN false
   WHEN f.grain='day' THEN EXISTS(SELECT 1 FROM public.readmodel_presence_account_day_buckets b
    WHERE b.organization_id=tenant AND b.device_id=f.device_id AND b.bucket_start=f.bucket_start
    AND (history_days IS NULL OR b.bucket_start=ANY(history_days))
    AND b.identity_days=read_presence_platform_state.identity_days AND b.valid_until>statement_timestamp())
   WHEN f.grain='hour' THEN EXISTS(SELECT 1 FROM public.readmodel_presence_account_buckets b
    WHERE b.organization_id=tenant AND b.device_id=f.device_id AND b.bucket_start=f.bucket_start
    AND b.identity_days=read_presence_platform_state.identity_days AND b.valid_until>statement_timestamp())
   ELSE false END accounts_ready
  FROM generate_series(date_trunc('day',lower_bound,'UTC'),date_trunc('day',upper_bound-interval '1 microsecond','UTC'),interval '24 hours') calendar(day)
  CROSS JOIN LATERAL public.read_presence_fragments(tenant,'',greatest(lower_bound,calendar.day),calendar.day+least(interval '24 hours',upper_bound-calendar.day)) f
  WHERE calendar.day<upper_bound AND (history_build IS NULL OR calendar.day<full_from OR calendar.day>=today) AND f.provider<>ALL(excluded)
 ), account_fragments AS MATERIALIZED (
  SELECT f.* FROM fragments f WHERE f.grain<>'base'
  UNION ALL
  -- A shorter identity window has a third partial-day edge inside the closed
  -- business base. Read only its keys, without counting its visits twice.
  SELECT f.*,CASE WHEN f.grain='day' THEN EXISTS(SELECT 1 FROM public.readmodel_presence_account_day_buckets b
    WHERE b.organization_id=tenant AND b.device_id=f.device_id AND b.bucket_start=f.bucket_start
    AND (history_days IS NULL OR b.bucket_start=ANY(history_days))
    AND b.identity_days=read_presence_platform_state.identity_days AND b.valid_until>statement_timestamp())
   WHEN f.grain='hour' THEN EXISTS(SELECT 1 FROM public.readmodel_presence_account_buckets b
    WHERE b.organization_id=tenant AND b.device_id=f.device_id AND b.bucket_start=f.bucket_start
    AND b.identity_days=read_presence_platform_state.identity_days AND b.valid_until>statement_timestamp())
   ELSE false END accounts_ready
  FROM public.read_presence_fragments(tenant,'',
   CASE WHEN history_build IS NOT NULL AND identity_cutoff<>'infinity'::timestamptz AND identity_days<least(31,data_days) AND identity_cutoff<today-(identity_days-1)*interval '24 hours' THEN identity_cutoff ELSE NULL END,
   today-(identity_days-1)*interval '24 hours') f WHERE f.provider<>ALL(excluded)
 ), device_seen AS MATERIALIZED (
  SELECT f.provider,f.device_id,max(f.last_seen) last_seen FROM fragments f GROUP BY f.provider,f.device_id
 ), device_expiry AS (
  SELECT d.provider,count(*)::bigint devices,min(d.last_seen) last_seen FROM device_seen d GROUP BY d.provider
 ), totals AS MATERIALIZED (
  SELECT f.provider,sum(f.visits)::bigint visits,sum(f.blocked)::bigint blocked,max(f.last_seen) last_seen,min(f.first_seen) first_seen,
   min(f.first_seen)+data_days*interval '24 hours' valid_until
  FROM fragments f GROUP BY f.provider
 ), fallback AS MATERIALIZED (
  -- Decide eligibility before touching source keys. Otherwise join reordering
  -- may run a raw lookup for every clean fragment before its anti-join rejects it.
  SELECT f.device_id,f.provider,f.bucket_start,f.window_end FROM account_fragments f
  WHERE NOT f.accounts_ready AND identity_cutoff<>'infinity'::timestamptz
 ), key_rows AS (
  SELECT k.provider,k.user_key,k.last_seen FROM public.readmodel_presence_history_keys k
  WHERE history_build IS NOT NULL AND identity_cutoff<>'infinity'::timestamptz AND k.organization_id=tenant AND k.build=history_build
   AND k.last_seen>=identity_cutoff AND k.provider<>ALL(excluded)
  UNION ALL
  SELECT f.provider,a.user_key,a.last_seen FROM account_fragments f JOIN public.readmodel_presence_account_days a
   ON a.organization_id=tenant AND a.device_id=f.device_id AND a.bucket_start=f.bucket_start AND a.provider=f.provider
  WHERE f.grain='day' AND f.accounts_ready AND a.last_seen>=identity_cutoff
   AND (history_days IS NULL OR a.bucket_start=ANY(history_days))
   AND a.bucket_start>=date_trunc('day',lower_bound,'UTC') AND a.bucket_start<requested_to
  UNION ALL
  SELECT f.provider,a.user_key,a.last_seen FROM account_fragments f JOIN public.readmodel_presence_account_hours a
   ON a.organization_id=tenant AND a.device_id=f.device_id AND a.bucket_start=f.bucket_start AND a.provider=f.provider
  WHERE f.grain='hour' AND f.accounts_ready AND a.last_seen>=identity_cutoff
   AND a.bucket_start>=date_trunc('hour',lower_bound,'UTC') AND a.bucket_start<requested_to
  UNION ALL
  SELECT raw.provider,raw.user_key,raw.last_seen FROM fallback f CROSS JOIN LATERAL (
   SELECT e.provider,e.user_key,max(e.occurred_at) last_seen FROM public.shadow_events e
   WHERE e.organization_id=tenant AND e.device_id=f.device_id AND e.provider=f.provider AND e.detector='presence' AND e.user_key<>''
   AND e.occurred_at>=lower_bound AND e.occurred_at<requested_to AND e.occurred_at>=identity_cutoff
   AND e.occurred_at>=f.bucket_start AND e.occurred_at<f.window_end GROUP BY e.provider,e.user_key OFFSET 0) raw
 ), keys AS (
  -- Opaque key equality is byte-exact; locale-aware ordering adds no meaning
  -- and makes the global distinct sort needlessly expensive.
  SELECT k.provider,k.user_key COLLATE "C" user_key,max(k.last_seen) last_seen FROM key_rows k GROUP BY k.provider,k.user_key COLLATE "C"
 ), counts AS (
  SELECT k.provider,count(*)::bigint accounts,min(k.last_seen) last_seen,
   min(k.last_seen)+identity_days*interval '24 hours' valid_until FROM keys k GROUP BY k.provider
 ), expiring AS (
  SELECT d.provider,d.last_seen+window_width expires_at,1::bigint devices,0::bigint accounts FROM device_seen d
   WHERE d.last_seen+window_width>=upper_bound AND d.last_seen+window_width<=schedule_end
  UNION ALL
  SELECT k.provider,k.last_seen+identity_width,0::bigint,1::bigint FROM keys k
   WHERE k.last_seen+identity_width>=upper_bound AND k.last_seen+identity_width<=schedule_end
 ), expiration_counts AS MATERIALIZED (
  -- Bound the anonymous schedule before JSON allocation. The publisher refuses
  -- the overflow sentinel rather than publish an incomplete expiry timeline.
  SELECT e.provider,e.expires_at,sum(e.devices)::bigint devices,sum(e.accounts)::bigint accounts
  FROM expiring e GROUP BY e.provider,e.expires_at ORDER BY e.expires_at,e.provider LIMIT 65537
 ), schedules AS (
  SELECT e.provider,jsonb_agg(jsonb_build_array(e.expires_at,e.devices,e.accounts) ORDER BY e.expires_at) timeline
  FROM expiration_counts e GROUP BY e.provider
 ) SELECT t.provider,t.visits,t.blocked,d.devices,coalesce(c.accounts,0)::bigint,t.last_seen,t.first_seen,
  least(t.valid_until,coalesce(c.valid_until,'infinity'::timestamptz)),d.last_seen,c.last_seen,coalesce(s.timeline,'[]'::jsonb)
 FROM totals t JOIN device_expiry d ON d.provider=t.provider LEFT JOIN counts c ON c.provider=t.provider LEFT JOIN schedules s ON s.provider=t.provider
 WHERE d.devices>=min_devices ORDER BY t.last_seen DESC,t.provider;
END $state$;
REVOKE ALL ON FUNCTION public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) FROM PUBLIC;

-- Keep the public API unchanged; only owner callers can inspect the expiry.
CREATE OR REPLACE FUNCTION public.read_presence_platforms(tenant uuid,requested_from timestamptz,requested_to timestamptz,identity_days integer,min_devices integer,excluded text[])
RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $platforms$
 SELECT s.provider,s.visits,s.blocked,s.devices,s.accounts,s.last_seen
 FROM public.read_presence_platform_state($1,$2,$3,$4,$5,$6) s
 ORDER BY s.last_seen DESC,s.provider LIMIT 256;
$platforms$;
REVOKE ALL ON FUNCTION public.read_presence_platforms(uuid,timestamptz,timestamptz,integer,integer,text[]) FROM PUBLIC;
