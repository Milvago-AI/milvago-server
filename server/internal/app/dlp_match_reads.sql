-- Evaluate filters before returning any trace. All values stay bound; only the
-- four closed metadata keys and two fixed operators shape the point predicate.
CREATE OR REPLACE FUNCTION public.retained_dlp_matches(requested_org uuid,requested_device uuid,requested_event uuid,
 criteria jsonb,patterns text[],match_any boolean) RETURNS boolean
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS $dlp_match$
DECLARE receipt record; entry record; clauses text[]:='{}'; predicate text; matched boolean;
BEGIN
 IF requested_org IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'DLP filter scope mismatch' USING ERRCODE='42501';
 END IF;
 IF jsonb_typeof(criteria)<>'object' OR pg_column_size(criteria)>2048 THEN
  RAISE EXCEPTION 'invalid DLP filter criteria' USING ERRCODE='22023';
 END IF;
 IF (SELECT count(*) FROM jsonb_each(criteria)) NOT BETWEEN 1 AND 4
 OR EXISTS(SELECT 1 FROM jsonb_each(criteria) e(key,value)
  WHERE key NOT IN('rule_id','mode','consequence','outcome') OR jsonb_typeof(value)<>'string'
  OR octet_length(value#>>'{}') NOT BETWEEN 1 AND 200)
 OR cardinality(patterns)>4
 OR (cardinality(patterns)>0 AND (array_ndims(patterns)<>1 OR array_lower(patterns,1)<>1))
 OR EXISTS(SELECT 1 FROM unnest(patterns) p(key) WHERE key IS NULL OR NOT criteria ? key)
 OR (SELECT count(DISTINCT key) FROM unnest(patterns) p(key))<>cardinality(patterns) THEN
  RAISE EXCEPTION 'invalid DLP filter criteria' USING ERRCODE='22023';
 END IF;
 IF cardinality(patterns)=0 AND NOT match_any THEN
  -- The array contains one object: all fields must match the same decision.
  predicate:='d.decisions @> jsonb_build_array($6::jsonb)';
 ELSE
  FOR entry IN SELECT key FROM jsonb_each(criteria) ORDER BY key LOOP
   clauses:=array_append(clauses,format('(item->>%L %s ($6::jsonb->>%L))',entry.key,
    CASE WHEN entry.key=ANY(patterns) THEN '~*' ELSE '=' END,entry.key));
  END LOOP;
  predicate:='EXISTS(SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d.decisions)=''array'' THEN d.decisions ELSE ''[]''::jsonb END) item WHERE '
   ||array_to_string(clauses,CASE WHEN match_any THEN ' OR ' ELSE ' AND ' END)||')';
 END IF;
 FOR receipt IN SELECT r.decision_id,r.occurred_at FROM public.dlp_event_registry r
 WHERE r.organization_id=requested_org AND r.device_id=requested_device AND r.event_id=requested_event LOOP
  EXECUTE 'SELECT EXISTS(SELECT 1 FROM public.dlp_decisions d WHERE d.organization_id=$1 AND d.id=$2
   AND d.occurred_at=$3 AND d.device_id=$4 AND d.event_id=$5 AND d.expires_at>now() AND ('||predicate||'))'
  INTO matched USING requested_org,receipt.decision_id,receipt.occurred_at,requested_device,requested_event,criteria;
  IF matched THEN RETURN true; END IF;
 END LOOP;
 RETURN false;
END $dlp_match$;
REVOKE ALL ON FUNCTION public.retained_dlp_matches(uuid,uuid,uuid,jsonb,text[],boolean) FROM PUBLIC;
