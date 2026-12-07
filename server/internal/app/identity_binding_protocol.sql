CREATE OR REPLACE FUNCTION public.require_identity_binding_context(tenant uuid)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $context$
DECLARE valid boolean;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding organization scope mismatch';
 END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding requires a fresh statement';
 END IF;
 WITH RECURSIVE up(id,parent_id,depth) AS(
 SELECT o.id,o.parent_id,0 FROM public.organizations o WHERE o.id=tenant
 UNION ALL SELECT o.id,o.parent_id,u.depth+1 FROM up u JOIN public.organizations o ON o.id=u.parent_id WHERE u.depth<20)
 SELECT count(*) BETWEEN 1 AND 21 AND coalesce(bool_or(u.parent_id IS NULL),false)
 AND coalesce(bool_and(pg_catalog.milvago_advisory_lock_held(hashtextextended('milvago-barrier:'||u.id::text,0),true)),false) INTO valid FROM up u;
 IF valid IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding requires its complete privacy chain';
 END IF;
END $context$;
REVOKE ALL ON FUNCTION public.require_identity_binding_context(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.record_identity_binding(tenant uuid,device_key uuid,subject_key uuid,identity_days integer)
RETURNS timestamptz LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $record$
DECLARE previous public.identity_binding_windows%ROWTYPE; current_binding public.device_collaborators%ROWTYPE;
 has_current boolean; has_previous boolean; boundary timestamptz;
BEGIN
 IF identity_days NOT BETWEEN 7 AND 1095 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity binding retention'; END IF;
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding organization unavailable'; END IF;
 PERFORM 1 FROM public.devices WHERE organization_id=tenant AND id=device_key AND status='approved' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding device unavailable'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=tenant AND id=subject_key) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding subject unavailable';
 END IF;
 IF EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=tenant AND subject_id=subject_key) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_erasure_pending',MESSAGE='identity erasure is pending';
 END IF;
 boundary:=clock_timestamp();
 SELECT * INTO current_binding FROM public.device_collaborators WHERE organization_id=tenant AND device_id=device_key;
 has_current:=FOUND;
 SELECT * INTO previous FROM public.identity_binding_windows WHERE organization_id=tenant AND device_id=device_key ORDER BY bound_at DESC LIMIT 1 FOR UPDATE;
 has_previous:=FOUND;
 IF has_current AND (NOT has_previous OR current_binding.bound_at<>previous.bound_at OR current_binding.expires_at<>previous.until_at
 OR (previous.subject_present AND current_binding.collaborator_id<>previous.subject_id)
 OR (NOT previous.subject_present AND current_binding.expires_at>boundary)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding history requires bootstrap';
 END IF;
 IF has_previous AND previous.bound_at>=boundary THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding clock moved backwards';
 END IF;
 IF has_previous AND previous.until_at>boundary THEN
  IF NOT has_current THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding current state is unavailable'; END IF;
  UPDATE public.identity_binding_windows SET until_at=boundary,binding_period=tstzrange(previous.bound_at,boundary,'[)'),
   identity_until=previous.identity_until-(previous.until_at-boundary),expires_at=previous.expires_at-(previous.until_at-boundary)
  WHERE organization_id=tenant AND device_id=device_key AND bound_at=previous.bound_at;
 END IF;
 INSERT INTO public.identity_binding_windows(organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 VALUES(tenant,device_key,boundary,boundary+interval '8 hours',tstzrange(boundary,boundary+interval '8 hours','[)'),subject_key,true,false,
 boundary+interval '8 hours'+identity_days*interval '24 hours',boundary+interval '8 hours'+1096*interval '24 hours');
 INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 VALUES(tenant,device_key,subject_key,boundary,boundary+interval '8 hours') ON CONFLICT(organization_id,device_id)
 DO UPDATE SET collaborator_id=excluded.collaborator_id,bound_at=excluded.bound_at,expires_at=excluded.expires_at;
 RETURN boundary;
END $record$;
REVOKE ALL ON FUNCTION public.record_identity_binding(uuid,uuid,uuid,integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.close_identity_binding(tenant uuid,device_key uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $close$
DECLARE previous public.identity_binding_windows%ROWTYPE; current_binding public.device_collaborators%ROWTYPE;
 has_current boolean; has_previous boolean; boundary timestamptz;
BEGIN
 PERFORM public.require_identity_binding_context(tenant);
 PERFORM 1 FROM public.readmodel_lock_parents(tenant);
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding organization unavailable'; END IF;
 PERFORM 1 FROM public.devices WHERE organization_id=tenant AND id=device_key FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding device unavailable'; END IF;
 boundary:=clock_timestamp();
 SELECT * INTO current_binding FROM public.device_collaborators WHERE organization_id=tenant AND device_id=device_key;
 has_current:=FOUND;
 SELECT * INTO previous FROM public.identity_binding_windows WHERE organization_id=tenant AND device_id=device_key ORDER BY bound_at DESC LIMIT 1 FOR UPDATE;
 has_previous:=FOUND;
 IF NOT has_current THEN
  IF has_previous AND previous.until_at>boundary THEN RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding current state is unavailable'; END IF;
  RETURN false;
 END IF;
 IF NOT has_previous OR current_binding.bound_at<>previous.bound_at OR current_binding.expires_at<>previous.until_at
 OR (previous.subject_present AND current_binding.collaborator_id<>previous.subject_id)
 OR (NOT previous.subject_present AND current_binding.expires_at>boundary) OR previous.bound_at>=boundary THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding history requires bootstrap';
 END IF;
 IF previous.until_at>boundary THEN
  UPDATE public.identity_binding_windows SET until_at=boundary,binding_period=tstzrange(previous.bound_at,boundary,'[)'),
   identity_until=previous.identity_until-(previous.until_at-boundary),expires_at=previous.expires_at-(previous.until_at-boundary)
  WHERE organization_id=tenant AND device_id=device_key AND bound_at=previous.bound_at;
 END IF;
 DELETE FROM public.device_collaborators WHERE organization_id=tenant AND device_id=device_key;
 RETURN true;
END $close$;
REVOKE ALL ON FUNCTION public.close_identity_binding(uuid,uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.resolve_identity_binding(tenant uuid,device_key uuid,event_at timestamptz)
RETURNS TABLE(collaborator uuid,erased boolean,identity_allowed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 1
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $resolve$
DECLARE candidate public.identity_binding_windows%ROWTYPE; current_binding public.device_collaborators%ROWTYPE;
 has_current boolean; has_candidate boolean; current_at timestamptz;
 floor_table boolean; floor_reader boolean; floor_trigger boolean; policy_allowed boolean:=true;
BEGIN
 IF NOT isfinite(event_at) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity binding event time'; END IF;
 PERFORM public.require_identity_binding_context(tenant);
 SELECT to_regclass('public.identity_read_floors') IS NOT NULL,
 to_regprocedure('public.identity_retained_after(uuid)') IS NOT NULL,
 to_regprocedure('public.advance_identity_read_floor()') IS NOT NULL INTO floor_table,floor_reader,floor_trigger;
 IF floor_table OR floor_reader OR floor_trigger THEN
  IF NOT floor_table OR NOT floor_reader OR NOT floor_trigger THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention protocol is incomplete';
  END IF;
  policy_allowed:=event_at>=public.identity_retained_after(tenant);
 END IF;
 PERFORM 1 FROM public.devices WHERE organization_id=tenant AND id=device_key FOR KEY SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding device unavailable'; END IF;
 current_at:=clock_timestamp();
 SELECT * INTO current_binding FROM public.device_collaborators WHERE organization_id=tenant AND device_id=device_key;
 has_current:=FOUND;
 SELECT * INTO candidate FROM public.identity_binding_windows WHERE organization_id=tenant AND device_id=device_key AND bound_at<=event_at ORDER BY bound_at DESC LIMIT 1;
 has_candidate:=FOUND;
 collaborator:=NULL;erased:=false;identity_allowed:=policy_allowed;
 IF NOT has_candidate OR candidate.until_at<=event_at THEN
  IF has_current AND current_binding.bound_at<=event_at AND current_binding.expires_at>event_at THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding history requires bootstrap';
  END IF;
  RETURN NEXT;RETURN;
 END IF;
 IF candidate.until_at>current_at AND (NOT has_current OR current_binding.bound_at<>candidate.bound_at OR current_binding.expires_at<>candidate.until_at
 OR (candidate.subject_present AND current_binding.collaborator_id<>candidate.subject_id)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding current state is unavailable';
 END IF;
 erased:=candidate.erased OR (candidate.subject_present AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j WHERE j.organization_id=tenant AND j.subject_id=candidate.subject_id));
 identity_allowed:=policy_allowed AND NOT erased AND candidate.subject_present AND candidate.identity_until>current_at;
 IF identity_allowed THEN collaborator:=candidate.subject_id;END IF;
 RETURN NEXT;
END $resolve$;
REVOKE ALL ON FUNCTION public.resolve_identity_binding(uuid,uuid,timestamptz) FROM PUBLIC;

-- Reuse the privacy chain, retention floor and device pin for one bounded
-- transaction. Read each event's binding state and expiry at resolution time.
CREATE OR REPLACE FUNCTION public.resolve_identity_binding_batch(tenant uuid,device_key uuid,event_times timestamptz[])
RETURNS TABLE(ordinality bigint,collaborator uuid,erased boolean,identity_allowed boolean)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE ROWS 100
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off AS $resolve_batch$
DECLARE candidate public.identity_binding_windows%ROWTYPE; current_binding public.device_collaborators%ROWTYPE;
 has_current boolean; has_candidate boolean; current_at timestamptz; event_at timestamptz;
 floor_table boolean; floor_reader boolean; floor_trigger boolean; policy_floor timestamptz:='-infinity'; policy_allowed boolean;
BEGIN
 IF cardinality(event_times) NOT BETWEEN 1 AND 100 OR array_ndims(event_times)<>1 OR array_lower(event_times,1)<>1 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity binding batch';
 END IF;
 PERFORM public.require_identity_binding_context(tenant);
 SELECT to_regclass('public.identity_read_floors') IS NOT NULL,
 to_regprocedure('public.identity_retained_after(uuid)') IS NOT NULL,
 to_regprocedure('public.advance_identity_read_floor()') IS NOT NULL INTO floor_table,floor_reader,floor_trigger;
 IF floor_table OR floor_reader OR floor_trigger THEN
  IF NOT floor_table OR NOT floor_reader OR NOT floor_trigger THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity retention protocol is incomplete';
  END IF;
  policy_floor:=public.identity_retained_after(tenant);
 END IF;
 PERFORM 1 FROM public.devices WHERE organization_id=tenant AND id=device_key FOR KEY SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding device unavailable'; END IF;
 ordinality:=0;
 FOREACH event_at IN ARRAY event_times LOOP
  IF event_at IS NULL OR NOT isfinite(event_at) THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid identity binding event time';
  END IF;
  ordinality:=ordinality+1;
  policy_allowed:=event_at>=policy_floor;
  current_at:=clock_timestamp();
  SELECT * INTO current_binding FROM public.device_collaborators WHERE organization_id=tenant AND device_id=device_key;
  has_current:=FOUND;
  SELECT * INTO candidate FROM public.identity_binding_windows WHERE organization_id=tenant AND device_id=device_key AND bound_at<=event_at ORDER BY bound_at DESC LIMIT 1;
  has_candidate:=FOUND;
  collaborator:=NULL;erased:=false;identity_allowed:=policy_allowed;
  IF NOT has_candidate OR candidate.until_at<=event_at THEN
   IF has_current AND current_binding.bound_at<=event_at AND current_binding.expires_at>event_at THEN
    RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding history requires bootstrap';
   END IF;
   RETURN NEXT;CONTINUE;
  END IF;
  IF candidate.until_at>current_at AND (NOT has_current OR current_binding.bound_at<>candidate.bound_at OR current_binding.expires_at<>candidate.until_at
   OR (candidate.subject_present AND current_binding.collaborator_id<>candidate.subject_id)) THEN
   RAISE EXCEPTION USING ERRCODE='55000',CONSTRAINT='milvago_identity_binding_not_ready',MESSAGE='identity binding current state is unavailable';
  END IF;
  erased:=candidate.erased OR (candidate.subject_present AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs j WHERE j.organization_id=tenant AND j.subject_id=candidate.subject_id));
  identity_allowed:=policy_allowed AND NOT erased AND candidate.subject_present AND candidate.identity_until>current_at;
  IF identity_allowed THEN collaborator:=candidate.subject_id;END IF;
  RETURN NEXT;
 END LOOP;
END $resolve_batch$;
REVOKE ALL ON FUNCTION public.resolve_identity_binding_batch(uuid,uuid,timestamptz[]) FROM PUBLIC;
