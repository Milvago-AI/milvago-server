-- The physical directory remains useful through asynchronous expiry. Replace
-- every published day outside the policy, plus both partial boundary days,
-- before its rows can influence a current answer. More than 32 days defers the
-- request; it never silently authorizes a physically retained prefix.
CREATE OR REPLACE FUNCTION public.conversation_global_policy_hours(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,correlations_only boolean)
RETURNS timestamptz[] LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $eligible_hours$
DECLARE days timestamptz[]; hours timestamptz[]; floor_day timestamptz; today timestamptz;
 next_at timestamptz; until_at timestamptz; found_day timestamptz; retired_day timestamptz;
 active_phase text; part integer; attempt integer; exhausted boolean;
BEGIN
 IF correlations_only THEN
  IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global correlation policy scope mismatch';
  END IF;
  IF octet_length(source_name)>1024 OR octet_length(tool_name)>1024 OR octet_length(provider_name)>1024 THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global correlation policy scope';
  END IF;
 ELSE
  PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[]::text[]);
 END IF;
 hours:=public.conversation_global_dirty_hours(tenant,device_key);
 floor_day:=date_trunc('day',public.conversation_retained_after(),'UTC');
 today:=date_trunc('day',statement_timestamp(),'UTC');
 IF NOT isfinite(floor_day) OR floor_day>today THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation eligibility policy is unavailable';
 END IF;
 SELECT e.phase,e.retiring_day INTO active_phase,retired_day FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 SELECT coalesce(array_agg(DISTINCT date_trunc('day',b.value,'UTC')),ARRAY[]::timestamptz[]) INTO days FROM unnest(hours) b(value);
 FOREACH found_day IN ARRAY ARRAY[floor_day,today] LOOP
  IF (active_phase IS DISTINCT FROM 'committed' OR found_day IS DISTINCT FROM retired_day) AND NOT(found_day=ANY(days)) THEN
   days:=array_append(days,found_day);
  END IF;
 END LOOP;
 IF cardinality(days)>32 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation policy replacement exceeds its day bound';
 END IF;
 -- The existing scope/hour covering index permits one seek per populated day,
 -- including an empty or sparse history. Never DISTINCT-scan years of heads.
 FOR part IN 1..2 LOOP
  next_at:=CASE WHEN part=1 THEN '-infinity'::timestamptz ELSE today END;
  until_at:=CASE WHEN part=1 THEN floor_day+interval '24 hours' ELSE 'infinity'::timestamptz END;
  exhausted:=false;
  FOR attempt IN 1..34 LOOP
   IF correlations_only THEN
    -- The native PK orders device/hour before arbitrary provider keys. A
    -- conservative device-wide day set keeps sparse mixed-provider seeks bounded.
    SELECT date_trunc('day',h.bucket_start,'UTC') INTO found_day FROM public.readmodel_conversation_correlations h
    WHERE h.organization_id=tenant AND h.device_id=device_key
    AND h.bucket_start>=next_at AND h.bucket_start<until_at ORDER BY h.bucket_start LIMIT 1;
   ELSE
    SELECT date_trunc('day',h.bucket_start,'UTC') INTO found_day FROM public.readmodel_conversation_starts h
    WHERE h.organization_id=tenant AND h.device_id=device_key AND h.source=source_name AND h.tool=tool_name AND h.provider=provider_name
    AND h.bucket_start>=next_at AND h.bucket_start<until_at ORDER BY h.bucket_start LIMIT 1;
   END IF;
   IF NOT FOUND THEN exhausted:=true; EXIT; END IF;
   IF NOT isfinite(found_day) THEN
    RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation policy header has a nonfinite day';
   END IF;
   IF (active_phase IS DISTINCT FROM 'committed' OR found_day IS DISTINCT FROM retired_day) AND NOT(found_day=ANY(days)) THEN
    days:=array_append(days,found_day);
    IF cardinality(days)>32 THEN
     RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation policy replacement exceeds its day bound';
    END IF;
   END IF;
   next_at:=found_day+interval '24 hours';
  END LOOP;
  IF NOT exhausted THEN
   RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_conversation_global_backlog',MESSAGE='global conversation policy enumeration did not converge';
  END IF;
 END LOOP;
 SELECT array_agg(h.value ORDER BY h.value) INTO hours FROM unnest(days) d(value)
 CROSS JOIN LATERAL generate_series(d.value,d.value+interval '23 hours',interval '1 hour') h(value);
 RETURN hours;
END $eligible_hours$;
REVOKE ALL ON FUNCTION public.conversation_global_policy_hours(uuid,uuid,text,text,text,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_eligible_hours(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text)
RETURNS timestamptz[] LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $hours$
BEGIN
 RETURN public.conversation_global_policy_hours(tenant,device_key,source_name,tool_name,provider_name,false);
END $hours$;
REVOKE ALL ON FUNCTION public.conversation_global_eligible_hours(uuid,uuid,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.conversation_global_correlation_hours(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text)
RETURNS timestamptz[] LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $hours$
BEGIN
 RETURN public.conversation_global_policy_hours(tenant,device_key,source_name,tool_name,provider_name,true);
END $hours$;
REVOKE ALL ON FUNCTION public.conversation_global_correlation_hours(uuid,uuid,text,text,text) FROM PUBLIC;
