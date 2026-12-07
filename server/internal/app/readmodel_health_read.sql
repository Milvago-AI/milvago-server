CREATE OR REPLACE FUNCTION public.read_health_provider_totals(tenant uuid,expected_hours integer)
RETURNS TABLE(provider text,revision bigint,devices bigint,navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET timezone='UTC' SET jit=off ROWS 4096 AS $read$
DECLARE epoch public.health_provider_epochs%ROWTYPE; keys jsonb; dirty jsonb; due_count integer; key_count integer;
 floor_at timestamptz; policy jsonb; result jsonb; contract_ready boolean;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 WITH roots(root,prefix,producer,old_table,new_table) AS(VALUES
 ('public.health_provider_observations'::regclass,'health_observations','public.project_health_provider_observations()'::regprocedure,'old_observations','new_observations'),
 ('public.health_provider_device_totals'::regclass,'health_device_totals','public.project_health_provider_device_totals()'::regprocedure,'old_device_totals','new_device_totals')),
 relations AS(SELECT r.*,r.root AS id FROM roots r UNION ALL
 SELECT r.*,h.inhrelid FROM roots r JOIN pg_inherits h ON h.inhparent=r.root)
 SELECT count(*)=102 AND bool_and(t.tgenabled='O' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0
 AND NOT t.tgdeferrable AND t.tgfoid=r.producer
 AND ((t.tgname=r.prefix||'_insert' AND t.tgtype=4 AND t.tgoldtable IS NULL AND t.tgnewtable=r.new_table)
 OR(t.tgname=r.prefix||'_update' AND t.tgtype=16 AND t.tgoldtable=r.old_table AND t.tgnewtable=r.new_table)
 OR(t.tgname=r.prefix||'_delete' AND t.tgtype=8 AND t.tgoldtable=r.old_table AND t.tgnewtable IS NULL)))
 INTO contract_ready FROM relations r JOIN pg_trigger t ON t.tgrelid=r.id AND NOT t.tgisinternal;
 IF contract_ready IS NOT TRUE
 OR to_regprocedure('public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass
 AND tgname='health_projection_hour_fence' AND tgfoid='public.queue_health_projection_hour()'::regprocedure
 AND NOT tgisinternal AND tgenabled='O' AND tgtype=31 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass
 AND tgname='health_projection_report_queue' AND tgfoid='public.queue_health_projection_report()'::regprocedure
 AND NOT tgisinternal AND tgenabled='O' AND tgtype=29 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='queue_readmodel_change' AND NOT tgisinternal) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health aggregate producers are incomplete';
 END IF;
 SELECT * INTO epoch FROM public.health_provider_epochs e WHERE e.organization_id=tenant;
 SELECT p.configuration INTO STRICT policy FROM public.readmodel_health_privacy_level(tenant)p;
 IF epoch.phase IS DISTINCT FROM 'ready' OR epoch.window_hours IS DISTINCT FROM expected_hours
 OR coalesce(nullif(policy->'health_window_hours','null'::jsonb),'24'::jsonb) IS DISTINCT FROM to_jsonb(expected_hours)
 OR NOT EXISTS(SELECT 1 FROM public.settings s LEFT JOIN public.conversation_read_floors f ON f.organization_id=s.organization_id
 WHERE s.organization_id=tenant AND s.retention_days=epoch.data_days AND f.retained_after IS NOT DISTINCT FROM epoch.business_floor) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health aggregate policy is not ready';
 END IF;
 floor_at:=public.conversation_retained_after();
 WITH page AS MATERIALIZED(SELECT w.device_id,w.report_id,w.received_at FROM public.health_projection_work w
 WHERE w.organization_id=tenant ORDER BY w.device_id,w.report_id,w.received_at LIMIT 33)
 SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at)),'[]')
 INTO key_count,dirty FROM page;
 IF key_count>32 THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health source overlay is behind'; END IF;
 WITH page AS MATERIALIZED(SELECT h.device_id,h.report_id,h.received_at FROM public.health_provider_observations h
 WHERE h.organization_id=tenant AND h.transition_at<=statement_timestamp()
 ORDER BY h.transition_at,h.device_id,h.report_id,h.received_at,h.provider LIMIT 4097),
 reports AS(SELECT DISTINCT device_id,report_id,received_at FROM page)
 SELECT (SELECT count(*)::integer FROM page),coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at)),'[]')
 INTO due_count,keys FROM reports;
 IF due_count>4096 THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health clock overlay is behind'; END IF;
 SELECT count(*)::integer,jsonb_agg(k.value) INTO key_count,keys FROM(SELECT DISTINCT value FROM jsonb_array_elements(keys||dirty))k;
 keys:=coalesce(keys,'[]');
 IF key_count>32 OR octet_length(keys::text)>16384 THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health overlay exceeds its report bound';
 END IF;
 IF EXISTS(SELECT 1 FROM public.health_provider_observations h WHERE h.organization_id=tenant AND h.generation<epoch.generation)
 OR EXISTS(SELECT 1 FROM public.health_provider_observations h WHERE h.organization_id=tenant AND h.generation>epoch.generation) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health aggregate generation is incomplete';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(keys)k(device uuid,id uuid,at timestamptz) CROSS JOIN LATERAL(
 SELECT count(*) n FROM(SELECT 1 FROM public.health_provider_observations h WHERE h.organization_id=tenant
 AND h.device_id=k.device AND h.report_id=k.id AND h.received_at=k.at LIMIT 129)p)fanout WHERE fanout.n>128) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health overlay retained fanout unavailable';
 END IF;
 WITH old AS MATERIALIZED(
 SELECT h.* FROM jsonb_to_recordset(keys)k(device uuid,id uuid,at timestamptz)
 JOIN public.health_provider_observations h ON h.organization_id=tenant AND h.device_id=k.device AND h.report_id=k.id AND h.received_at=k.at),
 refreshed AS MATERIALIZED(
 SELECT h.device_id,h.report_id,h.received_at,h.provider,h.revision,h.window_end,h.expires_at,h.until_at,h.navigations,h.network,h.dom,h.responses
 FROM old h WHERE NOT EXISTS(SELECT 1 FROM jsonb_to_recordset(dirty)d(device uuid,id uuid,at timestamptz)
 WHERE d.device=h.device_id AND d.id=h.report_id AND d.at=h.received_at)
 UNION ALL
 SELECT k.device,k.id,k.at,c.provider,c.revision,h.window_end,h.expiry,least(h.expiry,h.window_end+interval '336 hours'),
 c.navigations,c.network,c.dom,c.responses FROM jsonb_to_recordset(dirty)k(device uuid,id uuid,at timestamptz)
 CROSS JOIN LATERAL(SELECT s.payload,s.window_end,coalesce(s.expires_at,s.received_at+interval '30 days') expiry
 FROM public.detector_health s WHERE s.organization_id=tenant AND s.device_id=k.device AND s.id=k.id AND s.received_at=k.at
 AND s.received_at>=date_trunc('day',k.at,'UTC') AND s.received_at<date_trunc('day',k.at,'UTC')+interval '24 hours' LIMIT 1)h
 CROSS JOIN LATERAL public.health_provider_counters(h.payload)c),
 current_values AS MATERIALIZED(
 SELECT r.*,CASE WHEN r.received_at<floor_at OR r.received_at>statement_timestamp() OR r.expires_at<=statement_timestamp()
 OR r.until_at<=statement_timestamp() OR r.window_end>statement_timestamp()+interval '1 minute'
 OR r.window_end<=statement_timestamp()-(epoch.window_hours+168)*interval '1 hour' THEN 0
 WHEN r.window_end>statement_timestamp()-epoch.window_hours*interval '1 hour' THEN 1 ELSE 2 END AS effective_stream FROM refreshed r),
 changes AS MATERIALIZED(
 SELECT o.device_id,o.provider,o.revision,-(o.stream=1)::integer::bigint current_reports,-(o.stream=2)::integer::bigint previous_reports,
 -CASE WHEN o.stream=1 THEN o.navigations ELSE 0 END nav,-CASE WHEN o.stream=1 THEN o.network ELSE 0 END net,
 -CASE WHEN o.stream=1 THEN o.dom ELSE 0 END dom_value,-CASE WHEN o.stream=1 THEN o.responses ELSE 0 END response_value,
 -CASE WHEN o.stream=2 THEN o.network+o.dom ELSE 0 END previous_value FROM old o
 UNION ALL SELECT c.device_id,c.provider,c.revision,(c.effective_stream=1)::integer::bigint,(c.effective_stream=2)::integer::bigint,
 CASE WHEN c.effective_stream=1 THEN c.navigations ELSE 0 END,CASE WHEN c.effective_stream=1 THEN c.network ELSE 0 END,
 CASE WHEN c.effective_stream=1 THEN c.dom ELSE 0 END,CASE WHEN c.effective_stream=1 THEN c.responses ELSE 0 END,
 CASE WHEN c.effective_stream=2 THEN c.network+c.dom ELSE 0 END FROM current_values c),
 device_changes AS MATERIALIZED(
 SELECT c.device_id,c.provider,c.revision,sum(c.current_reports)::bigint current_reports,sum(c.previous_reports)::bigint previous_reports,
 sum(c.nav)::bigint nav,sum(c.net)::bigint net,sum(c.dom_value)::bigint dom_value,sum(c.response_value)::bigint response_value,
 sum(c.previous_value)::bigint previous_value FROM changes c GROUP BY c.device_id,c.provider,c.revision),
 global_changes AS MATERIALIZED(
 SELECT d.provider,d.revision,sum(((coalesce(t.navigations,0)+d.nav)>0)::integer-(coalesce(t.navigations,0)>0)::integer)::bigint devices,
 sum(d.current_reports)::bigint current_reports,sum(d.previous_reports)::bigint previous_reports,sum(d.nav)::bigint nav,
 sum(d.net)::bigint net,sum(d.dom_value)::bigint dom_value,sum(d.response_value)::bigint response_value,sum(d.previous_value)::bigint previous_value
 FROM device_changes d LEFT JOIN public.health_provider_device_totals t ON t.organization_id=tenant AND t.device_id=d.device_id
 AND t.generation=epoch.generation AND t.provider=d.provider AND t.revision=d.revision GROUP BY d.provider,d.revision),
 base AS MATERIALIZED(SELECT g.* FROM public.health_provider_totals g WHERE g.organization_id=tenant AND g.generation=epoch.generation
 ORDER BY g.provider,g.revision LIMIT 4097), combined AS MATERIALIZED(
 SELECT coalesce(b.provider,d.provider) provider,coalesce(b.revision,d.revision) revision,
 coalesce(b.devices_reporting,0)+coalesce(d.devices,0) devices,coalesce(b.current_reports,0)+coalesce(d.current_reports,0) current_reports,
 coalesce(b.previous_reports,0)+coalesce(d.previous_reports,0) previous_reports,
 coalesce(b.navigations,0)+coalesce(d.nav,0) navigations,coalesce(b.network,0)+coalesce(d.net,0) network,
 coalesce(b.dom,0)+coalesce(d.dom_value,0) dom,coalesce(b.responses,0)+coalesce(d.response_value,0) responses,
 coalesce(b.previous_prompts,0)+coalesce(d.previous_value,0) previous_prompts
 FROM base b FULL JOIN global_changes d ON d.provider=b.provider AND d.revision=b.revision)
 SELECT jsonb_build_object('base_count',(SELECT count(*) FROM base),'items',coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.provider,c.revision DESC),'[]'))
 INTO result FROM combined c;
 IF (result->>'base_count')::integer>4096 OR jsonb_array_length(result->'items')>4096 THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health result exceeds its provider bound';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_to_recordset(result->'items')r(devices bigint,current_reports bigint,previous_reports bigint,
 navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
 WHERE least(r.devices,r.current_reports,r.previous_reports,r.navigations,r.network,r.dom,r.responses,r.previous_prompts)<0) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health overlay contribution is inconsistent';
 END IF;
 RETURN QUERY SELECT r.provider,r.revision,r.devices,r.navigations,r.network,r.dom,r.responses,r.previous_prompts
 FROM jsonb_to_recordset(result->'items')r(provider text,revision bigint,devices bigint,current_reports bigint,previous_reports bigint,
 navigations bigint,network bigint,dom bigint,responses bigint,previous_prompts bigint)
 WHERE r.current_reports>0 OR r.previous_reports>0 ORDER BY r.provider,r.revision DESC;
EXCEPTION WHEN SQLSTATE '22023' OR SQLSTATE '54000' OR SQLSTATE '22003' THEN
 RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_health_not_ready',MESSAGE='health overlay input is unavailable';
END $read$;
REVOKE ALL ON FUNCTION public.read_health_provider_totals(uuid,integer) FROM PUBLIC;
