-- Private readers do not certify coverage or authorize an API principal.
CREATE OR REPLACE FUNCTION public.validate_conversation_global_row_scope(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,keys text[])
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation scope denied';
 END IF;
 IF source_name<>'browser' OR provider_name NOT IN ('chatgpt.com','chat.openai.com')
 OR octet_length(tool_name)>1024 OR cardinality(keys)>256
 OR (cardinality(keys)>0 AND (array_ndims(keys)<>1 OR array_lower(keys,1)<>1)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation row scope';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(keys) k(value) WHERE k.value IS NULL OR octet_length(k.value)>4096
 OR NOT (k.value LIKE 'conv:%' OR k.value LIKE 'corr:%' OR k.value LIKE 'event:%'))
 OR (SELECT coalesce(sum(octet_length(k.value)),0) FROM unnest(keys) k(value))>1048576 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation row keys';
 END IF;
END
$fn$;
REVOKE ALL ON FUNCTION public.validate_conversation_global_row_scope(uuid,uuid,text,text,text,text[]) FROM PUBLIC;

-- STABLE keeps the integrity guard and result on the caller's statement snapshot.
CREATE OR REPLACE FUNCTION public.conversation_global_raw_rows(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,keys text[])
RETURNS TABLE(initial_key text,normalized_key text,first_at timestamptz,head_count bigint,message_head_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,keys);
 IF EXISTS(
 SELECT 1 FROM (SELECT DISTINCT k.value AS key FROM unnest(keys) k(value)) requested
 CROSS JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name AND b.initial_key=requested.key LIMIT 1) b
 LEFT JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=b.organization_id
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o
 WHERE (o.organization_id,o.device_id,o.source,o.tool,o.provider,o.initial_key,o.generation,o.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,0) LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n
 WHERE (n.organization_id,n.device_id,n.source,n.tool,n.provider,n.initial_key,n.generation,n.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,1) LIMIT 1) n ON true
 WHERE b.staged_generation IS NOT NULL
 AND (e.generation IS DISTINCT FROM b.staged_generation OR e.phase IS NULL OR e.phase NOT IN ('preparing','committed')
 OR o.initial_key IS NULL OR n.initial_key IS NULL)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation staged state incomplete';
 END IF;
 RETURN QUERY SELECT b.initial_key,
 CASE WHEN b.staged_generation IS NULL THEN b.normalized_key WHEN e.phase='committed' THEN n.normalized_key ELSE o.normalized_key END,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at WHEN e.phase='committed' THEN n.first_at ELSE o.first_at END,
 CASE WHEN b.staged_generation IS NULL THEN b.head_count WHEN e.phase='committed' THEN n.head_count ELSE o.head_count END,
 CASE WHEN b.staged_generation IS NULL THEN b.message_head_count WHEN e.phase='committed' THEN n.message_head_count ELSE o.message_head_count END
 FROM (SELECT DISTINCT k.value AS key FROM unnest(keys) k(value)) requested
 CROSS JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_raw b WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name AND b.initial_key=requested.key LIMIT 1) b
 LEFT JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=b.organization_id
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_raw_stage o
 WHERE (o.organization_id,o.device_id,o.source,o.tool,o.provider,o.initial_key,o.generation,o.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,0) LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_raw_stage n
 WHERE (n.organization_id,n.device_id,n.source,n.tool,n.provider,n.initial_key,n.generation,n.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,1) LIMIT 1) n ON true
;
END
$fn$;
REVOKE ALL ON FUNCTION public.conversation_global_raw_rows(uuid,uuid,text,text,text,text[]) FROM PUBLIC;

-- STABLE keeps the integrity guard and result on the caller's statement snapshot.
CREATE OR REPLACE FUNCTION public.conversation_global_canonical_rows(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,keys text[])
RETURNS TABLE(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER ROWS 256
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,keys);
 IF EXISTS(
 SELECT 1 FROM (SELECT DISTINCT k.value AS key FROM unnest(keys) k(value)) requested
 CROSS JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name AND b.initial_key=requested.key LIMIT 1) b
 LEFT JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=b.organization_id
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_global_stage o
 WHERE (o.organization_id,o.device_id,o.source,o.tool,o.provider,o.initial_key,o.generation,o.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,0) LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_global_stage n
 WHERE (n.organization_id,n.device_id,n.source,n.tool,n.provider,n.initial_key,n.generation,n.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,1) LIMIT 1) n ON true
 WHERE b.staged_generation IS NOT NULL
 AND (e.generation IS DISTINCT FROM b.staged_generation OR e.phase IS NULL OR e.phase NOT IN ('preparing','committed')
 OR o.initial_key IS NULL OR n.initial_key IS NULL)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation staged state incomplete';
 END IF;
 RETURN QUERY SELECT b.initial_key,
 CASE WHEN b.staged_generation IS NULL THEN b.first_at WHEN e.phase='committed' THEN n.first_at ELSE o.first_at END,
 CASE WHEN b.staged_generation IS NULL THEN b.raw_count WHEN e.phase='committed' THEN n.raw_count ELSE o.raw_count END,
 CASE WHEN b.staged_generation IS NULL THEN b.message_raw_count WHEN e.phase='committed' THEN n.message_raw_count ELSE o.message_raw_count END
 FROM (SELECT DISTINCT k.value AS key FROM unnest(keys) k(value)) requested
 CROSS JOIN LATERAL (SELECT b.* FROM public.readmodel_conversation_global b WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name AND b.initial_key=requested.key LIMIT 1) b
 LEFT JOIN public.readmodel_conversation_global_epoch e ON e.organization_id=b.organization_id
 LEFT JOIN LATERAL (SELECT o.* FROM public.readmodel_conversation_global_stage o
 WHERE (o.organization_id,o.device_id,o.source,o.tool,o.provider,o.initial_key,o.generation,o.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,0) LIMIT 1) o ON true
 LEFT JOIN LATERAL (SELECT n.* FROM public.readmodel_conversation_global_stage n
 WHERE (n.organization_id,n.device_id,n.source,n.tool,n.provider,n.initial_key,n.generation,n.side)
 =(b.organization_id,b.device_id,b.source,b.tool,b.provider,b.initial_key,b.staged_generation,1) LIMIT 1) n ON true
;
END
$fn$;
REVOKE ALL ON FUNCTION public.conversation_global_canonical_rows(uuid,uuid,text,text,text,text[]) FROM PUBLIC;

-- Each disjoint representation contributes at most one ordered candidate.
CREATE OR REPLACE FUNCTION public.conversation_global_raw_minimum(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,normalized text,want_new boolean)
RETURNS TABLE(initial_key text,first_at timestamptz)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER ROWS 1
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $fn$
DECLARE active_generation bigint; active_phase text; chosen_side smallint; chosen_key text; chosen_at timestamptz; chosen_generation bigint;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[normalized]);
 SELECT e.generation,e.phase INTO active_generation,active_phase
 FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 IF active_phase='committed' AND NOT want_new THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='retired global conversation view unavailable';
 END IF;
 chosen_side:=CASE WHEN want_new THEN 1 ELSE 0 END;
 SELECT c.initial_key,c.first_at,c.generation INTO chosen_key,chosen_at,chosen_generation FROM (
 (SELECT b.initial_key,b.first_at,NULL::bigint AS generation FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name
 AND b.normalized_key=normalized AND b.staged_generation IS NULL AND b.head_count>0
 ORDER BY b.first_at,b.initial_key LIMIT 1)
 UNION ALL
 (SELECT s.initial_key,s.first_at,s.generation FROM public.readmodel_conversation_raw_stage s
 WHERE s.organization_id=tenant AND s.device_id=device_key AND s.source=source_name AND s.tool=tool_name AND s.provider=provider_name
 AND s.generation=active_generation AND s.side=chosen_side AND active_phase IN ('preparing','committed')
 AND s.normalized_key=normalized AND s.head_count>0
 ORDER BY s.first_at,s.initial_key LIMIT 1)
 ) c ORDER BY c.first_at,c.initial_key LIMIT 1;
 IF chosen_key IS NOT NULL THEN
  IF chosen_generation IS NOT NULL AND NOT EXISTS(
   SELECT 1 FROM public.readmodel_conversation_raw b
   WHERE b.organization_id=tenant AND b.device_id=device_key AND b.source=source_name AND b.tool=tool_name AND b.provider=provider_name
   AND b.initial_key=chosen_key AND b.staged_generation=chosen_generation) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation staged minimum incomplete';
  END IF;
  -- The writer must also compare its expected positive count to the presence
  -- of a minimum. This lookup does not certify an entire scope's completeness.
  PERFORM r.initial_key FROM public.conversation_global_raw_rows(tenant,device_key,source_name,tool_name,provider_name,ARRAY[chosen_key]) r;
  IF NOT FOUND THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation minimum incomplete';
  END IF;
  RETURN QUERY SELECT chosen_key,chosen_at;
 END IF;
END
$fn$;
REVOKE ALL ON FUNCTION public.conversation_global_raw_minimum(uuid,uuid,text,text,text,text,boolean) FROM PUBLIC;

