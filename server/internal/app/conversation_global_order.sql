-- An indexed neighbor replaces a retained-history sort. This private primitive
-- does not authorize callers, certify coverage, or apply the future dirty overlay.
CREATE OR REPLACE FUNCTION public.conversation_global_neighbor(tenant uuid,device_key uuid,source_name text,tool_name text,provider_name text,
 boundary_at timestamptz,boundary_key text,direction integer)
RETURNS TABLE(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER ROWS 1
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto AS $neighbor$
DECLARE active_generation bigint; active_phase text; chosen_side smallint;
 comparison text; ordering text; query text; chosen_key text; chosen_at timestamptz; visible record;
BEGIN
 PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[boundary_key]);
 IF direction NOT IN (-1,1) OR NOT isfinite(boundary_at) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid global conversation order boundary';
 END IF;
 SELECT e.generation,e.phase INTO active_generation,active_phase FROM public.readmodel_conversation_global_epoch e WHERE e.organization_id=tenant;
 chosen_side:=CASE WHEN active_phase='committed' THEN 1 ELSE 0 END;
 -- Only closed fragments become SQL text; all scope, key and epoch values bind.
 comparison:=CASE WHEN direction=1 THEN '>' ELSE '<' END;
 ordering:=CASE WHEN direction=1 THEN 'ASC' ELSE 'DESC' END;
 query:='WITH candidates AS MATERIALIZED (
 (SELECT b.initial_key,b.first_at FROM public.readmodel_conversation_global b
 WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5
 AND b.staged_generation IS NULL AND b.message_raw_count>0
 AND (b.first_at,b.initial_key)'||comparison||'($6::timestamptz,$7::text)
 ORDER BY b.first_at '||ordering||',b.initial_key '||ordering||' LIMIT 1)
 UNION ALL
 (SELECT s.initial_key,s.first_at FROM public.readmodel_conversation_global_stage s
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source=$3 AND s.tool=$4 AND s.provider=$5
 AND s.generation=$8 AND s.side=$9 AND $10::text IN (''preparing'',''committed'') AND s.message_raw_count>0
 AND (s.first_at,s.initial_key)'||comparison||'($6::timestamptz,$7::text)
 ORDER BY s.first_at '||ordering||',s.initial_key '||ordering||' LIMIT 1))
 SELECT c.initial_key,c.first_at FROM candidates c ORDER BY c.first_at '||ordering||',c.initial_key '||ordering||' LIMIT 1';
 EXECUTE query INTO chosen_key,chosen_at USING tenant,device_key,source_name,tool_name,provider_name,boundary_at,boundary_key,active_generation,chosen_side,active_phase;
 IF chosen_key IS NULL THEN RETURN; END IF;
 SELECT r.* INTO visible FROM public.conversation_global_canonical_rows(tenant,device_key,source_name,tool_name,provider_name,ARRAY[chosen_key]) r;
 IF NOT FOUND OR visible.first_at IS DISTINCT FROM chosen_at OR visible.message_raw_count<=0 OR visible.raw_count<=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='global conversation order representation is incomplete';
 END IF;
 RETURN QUERY SELECT visible.initial_key::text,visible.first_at::timestamptz,visible.raw_count::bigint,visible.message_raw_count::bigint;
END $neighbor$;
REVOKE ALL ON FUNCTION public.conversation_global_neighbor(uuid,uuid,text,text,text,timestamptz,text,integer) FROM PUBLIC;
