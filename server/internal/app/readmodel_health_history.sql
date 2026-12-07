CREATE OR REPLACE FUNCTION public.read_health_provider_history(tenant uuid,day_end timestamptz,since_start timestamptz)
RETURNS TABLE(provider text,revision bigint,devices bigint,network bigint,dom bigint,navigations bigint,previous_prompts bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' SET jit=off ROWS 4096 AS $history$
DECLARE hours integer; dirty jsonb; pending integer; result jsonb;
BEGIN
 IF NOT isfinite(day_end) OR NOT isfinite(since_start) OR day_end<>date_trunc('day',day_end,'UTC')
 OR day_end<>date_trunc('day',statement_timestamp(),'UTC') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical health scope';
 END IF;
 PERFORM public.require_identity_binding_context(tenant);
 SELECT e.window_hours INTO hours FROM public.health_provider_epochs e WHERE e.organization_id=tenant;
 IF hours IS NULL THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='historical health coverage is unavailable'; END IF;
 -- Reuse the current privacy/policy/producer/coverage contract. Both STABLE
 -- calls share this statement snapshot, including queued source replacements.
 PERFORM 1 FROM public.read_health_provider_totals(tenant,hours) LIMIT 1;
 WITH page AS MATERIALIZED(SELECT w.device_id,w.report_id,w.received_at FROM public.health_projection_work w
 WHERE w.organization_id=tenant ORDER BY w.device_id,w.report_id,w.received_at LIMIT 33)
 SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at)),'[]')
 INTO pending,dirty FROM page;
 IF pending>32 THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='historical health source overlay is behind'; END IF;
 WITH eligible AS(
 SELECT h.device_id,h.provider,h.revision,h.window_end,h.navigations,h.network,h.dom
 FROM public.health_provider_observations h WHERE h.organization_id=tenant AND h.window_end<day_end
 AND h.window_end>=day_end-interval '192 hours' AND h.window_start>=since_start
 AND h.received_at>=(SELECT public.conversation_retained_after()) AND h.received_at<=statement_timestamp()
 AND h.expires_at>statement_timestamp() AND h.until_at>statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM jsonb_to_recordset(dirty)k(device uuid,id uuid,at timestamptz)
 WHERE k.device=h.device_id AND k.id=h.report_id AND k.at=h.received_at)
 UNION ALL
 SELECT k.device,c.provider,c.revision,h.window_end,c.navigations,c.network,c.dom
 FROM jsonb_to_recordset(dirty)k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT s.payload,s.window_start,s.window_end,coalesce(s.expires_at,s.received_at+interval '30 days') expiry
 FROM public.detector_health s WHERE s.organization_id=tenant AND s.device_id=k.device AND s.id=k.id AND s.received_at=k.at
 AND s.received_at>=date_trunc('day',k.at,'UTC') AND s.received_at<date_trunc('day',k.at,'UTC')+interval '24 hours' LIMIT 1)h
 CROSS JOIN LATERAL public.health_provider_counters(h.payload)c
 WHERE h.window_end<day_end AND h.window_end>=day_end-interval '192 hours' AND h.window_start>=since_start
 AND k.at>=(SELECT public.conversation_retained_after()) AND k.at<=statement_timestamp() AND h.expiry>statement_timestamp()),
 grouped AS(
 SELECT e.provider,e.revision,count(DISTINCT e.device_id) FILTER(WHERE e.window_end>=day_end-interval '24 hours' AND e.navigations>0) devices,
 coalesce(sum(e.network) FILTER(WHERE e.window_end>=day_end-interval '24 hours'),0)::bigint network,
 coalesce(sum(e.dom) FILTER(WHERE e.window_end>=day_end-interval '24 hours'),0)::bigint dom,
 coalesce(sum(e.navigations) FILTER(WHERE e.window_end>=day_end-interval '24 hours'),0)::bigint navigations,
 coalesce(sum(e.network+e.dom) FILTER(WHERE e.window_end<day_end-interval '24 hours'),0)::bigint previous_prompts
 FROM eligible e GROUP BY e.provider,e.revision ORDER BY e.provider,e.revision LIMIT 4097)
 SELECT coalesce(jsonb_agg(to_jsonb(g)),'[]') INTO result FROM grouped g;
 IF jsonb_array_length(result)>4096 THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='historical health result exceeds its provider bound'; END IF;
 RETURN QUERY SELECT r.provider,r.revision,r.devices,r.network,r.dom,r.navigations,r.previous_prompts
 FROM jsonb_to_recordset(result)r(provider text,revision bigint,devices bigint,network bigint,dom bigint,navigations bigint,previous_prompts bigint)
 ORDER BY r.provider,r.revision;
EXCEPTION WHEN SQLSTATE '22023' OR SQLSTATE '54000' OR SQLSTATE '22003' THEN
 RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='historical health input is unavailable';
END $history$;
REVOKE ALL ON FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz) FROM PUBLIC;
