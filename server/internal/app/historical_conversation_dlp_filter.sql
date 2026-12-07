CREATE FUNCTION public.historical_conversation_dlp_match(
 tenant uuid,device_key uuid,event_key uuid,event_at timestamptz,original_snapshot text,filters jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' SET plan_cache_mode=force_custom_plan AS $match$
DECLARE keys jsonb; item record; receipt record; fact record; matched boolean:=false; field text;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='historical DLP scope mismatch';
 END IF;
 IF NOT isfinite(event_at) OR event_at<'1970-01-01'::timestamptz OR event_at>='10000-01-01'::timestamptz
 OR octet_length(original_snapshot) NOT BETWEEN 4 AND 12288
 OR original_snapshot !~ '^[0-9]+:[0-9]+:[0-9,]*$'
 OR jsonb_typeof(filters) IS DISTINCT FROM 'object' OR octet_length(filters::text)>4096 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
 END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(filters))<>5
 OR NOT (filters ?& ARRAY['rule_id','mode','consequence','outcome','regex']) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
 END IF;
 FOREACH field IN ARRAY ARRAY['rule_id','mode','consequence','outcome'] LOOP
  IF jsonb_typeof(filters->field) IS DISTINCT FROM 'string' OR octet_length(filters->>field)>100
  OR (filters->>field) ~ '[[:cntrl:]]' THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
  END IF;
 END LOOP;
 IF jsonb_typeof(filters->'regex') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
 END IF;
 IF jsonb_array_length(filters->'regex')>4 OR EXISTS(
 SELECT 1 FROM jsonb_array_elements(filters->'regex') r(value)
 WHERE jsonb_typeof(r.value)<>'string' OR r.value#>>'{}' NOT IN('rule_id','mode','consequence','outcome')
 OR coalesce(filters->>(r.value#>>'{}'),'')='')
 OR (SELECT count(*)<>count(DISTINCT value) FROM jsonb_array_elements(filters->'regex'))
 OR (filters->>'rule_id'='' AND filters->>'mode'='' AND filters->>'consequence'='' AND filters->>'outcome'='') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
 END IF;
 IF (filters->>'rule_id'<>'' AND NOT (filters->'regex' ? 'rule_id') AND filters->>'rule_id' !~ '^[A-Za-z0-9_.-]{1,100}$')
 OR (filters->>'mode'<>'' AND NOT (filters->'regex' ? 'mode') AND filters->>'mode' NOT IN('active','simulation'))
 OR (filters->>'consequence'<>'' AND NOT (filters->'regex' ? 'consequence') AND filters->>'consequence' NOT IN('observe','warn','block','mask','replace'))
 OR (filters->>'outcome'<>'' AND NOT (filters->'regex' ? 'outcome') AND filters->>'outcome' NOT IN('unavailable','simulated','matched','blocked','overridden','prepared','final_blocked','observed','cancelled','observed_after_send')) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical DLP predicate';
 END IF;
 -- Seek one hash shard and the exact event prefix. Overflow refuses the point;
 -- LIMIT must never quietly turn a positive decision into a negative answer.
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',k.id,'at',k.occurred_at)),'[]'::jsonb) INTO keys
 FROM (SELECT id,occurred_at FROM public.dlp_event_links
 WHERE organization_id=tenant AND device_id=device_key AND event_id=event_key AND event_occurred_at=event_at
 ORDER BY id,occurred_at LIMIT 129) k;
 IF jsonb_array_length(keys)>128 THEN
  RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_history_dlp_link_limit',MESSAGE='historical DLP point exceeds its link bound';
 END IF;
 FOR item IN SELECT * FROM jsonb_to_recordset(keys) k(id uuid,at timestamptz) LOOP
  SELECT r.admitted_xid,r.occurred_at INTO receipt FROM public.dlp_registry r
  WHERE r.organization_id=tenant AND r.id=item.id;
  IF NOT FOUND OR receipt.occurred_at IS DISTINCT FROM item.at THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_history_dlp_receipt',MESSAGE='historical DLP receipt is unavailable';
  END IF;
  IF NOT pg_visible_in_snapshot(receipt.admitted_xid,original_snapshot::pg_snapshot) THEN CONTINUE; END IF;
  -- Dynamic point planning prunes the decision date before opening its leaves.
  -- No raw policy, decision JSON, identifiers or receipts leave this function.
  EXECUTE $point$SELECT c.expires_at,CASE WHEN __SHAPE__ THEN __PREDICATE__ END AS matches
   FROM public.dlp_decisions c WHERE c.organization_id=$1 AND c.id=$2 AND c.occurred_at=$3
   AND c.device_id=$4 AND c.event_id=$5 AND c.event_occurred_at=$6
   AND c.expires_at>statement_timestamp()$point$
  INTO fact USING tenant,item.id,item.at,device_key,event_key,event_at,filters;
  IF fact.expires_at IS NULL THEN CONTINUE; END IF;
  IF fact.matches IS NULL THEN
   RAISE EXCEPTION USING ERRCODE='54000',CONSTRAINT='milvago_history_dlp_shape_limit',MESSAGE='historical DLP point exceeds its metadata bound';
  END IF;
  matched:=matched OR fact.matches;
 END LOOP;
 RETURN matched;
END $match$;
REVOKE ALL ON FUNCTION public.historical_conversation_dlp_match(uuid,uuid,uuid,timestamptz,text,jsonb) FROM PUBLIC;
