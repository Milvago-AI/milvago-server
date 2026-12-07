-- Folding preserves the visible committed state and never clears the epoch:
-- stale hourly rows still require separate bounded collection before idle.
CREATE OR REPLACE FUNCTION public.fold_conversation_global_stages(tenant uuid,lease uuid,maximum integer,target_device uuid)
RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fold$
DECLARE active_generation bigint; phase text; coordinator bigint; root record; version record;
 folded integer:=0; changed bigint; removed bigint; pinned integer; target_filter text:=''; residual boolean;
BEGIN
 IF tenant IS NULL OR lease IS NULL OR maximum IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global folding scope'; END IF;
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global folding organization scope mismatch';
 END IF;
 IF maximum NOT BETWEEN 1 AND 5000 OR (target_device IS NOT NULL AND maximum>64) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global folding bound';
 END IF;
 IF target_device IS NULL THEN
 coordinator:=hashtextextended('milvago.global-conversation/org/'||tenant::text,0);
 IF NOT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted
 AND objsubid=1 AND mode='ExclusiveLock' AND classid=((coordinator>>32)&4294967295)::oid AND objid=(coordinator&4294967295)::oid
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exclusive global folding coordinator missing';
 END IF;
 PERFORM 1 FROM public.conversation_global_retirement_intent i
 WHERE i.organization_id=tenant AND i.lease_token=lease AND i.lease_until>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='active global folding lease missing';
 END IF;
 ELSE
  PERFORM public.require_conversation_global_retirement_stage(tenant,lease);
  SELECT count(*) INTO pinned FROM public.readmodel_lock_devices(tenant,ARRAY[target_device],true);
  IF pinned<>1 THEN RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='global folding device unavailable'; END IF;
  SELECT count(*) INTO pinned FROM public.try_conversation_global_devices(tenant,ARRAY[target_device],1);
  IF pinned<>1 THEN RAISE EXCEPTION USING ERRCODE='55P03',MESSAGE='global folding device coordinator unavailable'; END IF;
  target_filter:=' AND b.device_id=$4';
 END IF;
 SELECT e.generation,e.phase INTO active_generation,phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 IF phase IS DISTINCT FROM 'committed' OR active_generation IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding epoch is not committed';
 END IF;
 FOR root IN EXECUTE 'SELECT device_id,source,tool,provider,initial_key FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=$1 AND b.staged_generation=$2' ||target_filter||
 ' ORDER BY device_id,source,tool,provider,initial_key LIMIT $3'
 USING tenant,active_generation,maximum-folded,target_device LOOP
  SELECT o.initial_key AS old_key,n.initial_key AS new_key,n.normalized_key,n.first_at,n.head_count,n.message_head_count INTO version
  FROM (SELECT 1) singleton
  LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o WHERE o.organization_id=tenant AND o.device_id=root.device_id AND o.source=root.source AND o.tool=root.tool AND o.provider=root.provider AND o.initial_key=root.initial_key
   AND o.generation=active_generation AND o.side=0 LIMIT 1) o ON true
  LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n WHERE n.organization_id=tenant AND n.device_id=root.device_id AND n.source=root.source AND n.tool=root.tool AND n.provider=root.provider AND n.initial_key=root.initial_key
   AND n.generation=active_generation AND n.side=1 LIMIT 1) n ON true;
  IF version.old_key IS NULL OR version.new_key IS NULL OR EXISTS(
   SELECT 1 FROM public.readmodel_conversation_raw_stage s WHERE s.organization_id=tenant AND s.device_id=root.device_id AND s.source=root.source AND s.tool=root.tool AND s.provider=root.provider AND s.initial_key=root.initial_key AND s.generation<>active_generation LIMIT 1) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding stage is incomplete';
  END IF;
  IF version.head_count=0 THEN
   DELETE FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=root.device_id AND b.source=root.source AND b.tool=root.tool AND b.provider=root.provider AND b.initial_key=root.initial_key AND b.staged_generation=active_generation;
   GET DIAGNOSTICS changed=ROW_COUNT;
  ELSE
   UPDATE public.readmodel_conversation_raw b SET normalized_key=version.normalized_key,first_at=version.first_at,head_count=version.head_count,message_head_count=version.message_head_count,staged_generation=NULL
   WHERE b.organization_id=tenant AND b.device_id=root.device_id AND b.source=root.source AND b.tool=root.tool AND b.provider=root.provider AND b.initial_key=root.initial_key AND b.staged_generation=active_generation;
   GET DIAGNOSTICS changed=ROW_COUNT;
   DELETE FROM public.readmodel_conversation_raw_stage s WHERE s.organization_id=tenant AND s.device_id=root.device_id AND s.source=root.source AND s.tool=root.tool AND s.provider=root.provider AND s.initial_key=root.initial_key AND s.generation=active_generation;
   GET DIAGNOSTICS removed=ROW_COUNT;
   IF removed<>2 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding lost a stage side'; END IF;
  END IF;
  IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding lost its anchor'; END IF;
  folded:=folded+1;
 END LOOP;
 FOR root IN EXECUTE 'SELECT device_id,source,tool,provider,initial_key FROM public.readmodel_conversation_global b
 WHERE b.organization_id=$1 AND b.staged_generation=$2' ||target_filter||
 ' ORDER BY device_id,source,tool,provider,initial_key LIMIT $3'
 USING tenant,active_generation,maximum-folded,target_device LOOP
  SELECT o.initial_key AS old_key,n.initial_key AS new_key,n.first_at,n.raw_count,n.message_raw_count INTO version
  FROM (SELECT 1) singleton
  LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_global_stage o WHERE o.organization_id=tenant AND o.device_id=root.device_id AND o.source=root.source AND o.tool=root.tool AND o.provider=root.provider AND o.initial_key=root.initial_key
   AND o.generation=active_generation AND o.side=0 LIMIT 1) o ON true
  LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_global_stage n WHERE n.organization_id=tenant AND n.device_id=root.device_id AND n.source=root.source AND n.tool=root.tool AND n.provider=root.provider AND n.initial_key=root.initial_key
   AND n.generation=active_generation AND n.side=1 LIMIT 1) n ON true;
  IF version.old_key IS NULL OR version.new_key IS NULL OR EXISTS(
   SELECT 1 FROM public.readmodel_conversation_global_stage s WHERE s.organization_id=tenant AND s.device_id=root.device_id AND s.source=root.source AND s.tool=root.tool AND s.provider=root.provider AND s.initial_key=root.initial_key AND s.generation<>active_generation LIMIT 1) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding stage is incomplete';
  END IF;
  IF version.raw_count=0 THEN
   DELETE FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=root.device_id AND b.source=root.source AND b.tool=root.tool AND b.provider=root.provider AND b.initial_key=root.initial_key AND b.staged_generation=active_generation;
   GET DIAGNOSTICS changed=ROW_COUNT;
  ELSE
   UPDATE public.readmodel_conversation_global b SET first_at=version.first_at,raw_count=version.raw_count,message_raw_count=version.message_raw_count,staged_generation=NULL
   WHERE b.organization_id=tenant AND b.device_id=root.device_id AND b.source=root.source AND b.tool=root.tool AND b.provider=root.provider AND b.initial_key=root.initial_key AND b.staged_generation=active_generation;
   GET DIAGNOSTICS changed=ROW_COUNT;
   DELETE FROM public.readmodel_conversation_global_stage s WHERE s.organization_id=tenant AND s.device_id=root.device_id AND s.source=root.source AND s.tool=root.tool AND s.provider=root.provider AND s.initial_key=root.initial_key AND s.generation=active_generation;
   GET DIAGNOSTICS removed=ROW_COUNT;
   IF removed<>2 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding lost a stage side'; END IF;
  END IF;
  IF changed<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding lost its anchor'; END IF;
  folded:=folded+1;
 END LOOP;
 IF folded<maximum THEN
  IF target_device IS NULL THEN
   residual:=EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=tenant AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=tenant AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=tenant)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=tenant);
  ELSE
   residual:=EXISTS(SELECT 1 FROM public.readmodel_conversation_raw WHERE organization_id=tenant AND device_id=target_device AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=tenant AND device_id=target_device AND staged_generation IS NOT NULL)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=tenant AND device_id=target_device)
 OR EXISTS(SELECT 1 FROM public.readmodel_conversation_global_stage WHERE organization_id=tenant AND device_id=target_device);
  END IF;
  IF residual THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global folding found unowned residual stages'; END IF;
 END IF;
 RETURN folded;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION USING ERRCODE=SQLSTATE,MESSAGE='private global conversation stage folding failed';
END $fold$;
REVOKE ALL ON FUNCTION public.fold_conversation_global_stages(uuid,uuid,integer,uuid) FROM PUBLIC;

-- The existing exclusive maintenance entry retains its whole-organization bound.
CREATE OR REPLACE FUNCTION public.fold_conversation_global_stages(tenant uuid,lease uuid,maximum integer)
RETURNS integer LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $exclusive_fold$
BEGIN
 RETURN public.fold_conversation_global_stages(tenant,lease,maximum,NULL::uuid);
END $exclusive_fold$;
REVOKE ALL ON FUNCTION public.fold_conversation_global_stages(uuid,uuid,integer) FROM PUBLIC;
