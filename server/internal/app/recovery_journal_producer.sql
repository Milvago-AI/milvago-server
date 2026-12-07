CREATE OR REPLACE FUNCTION public.require_recovery_intent_producer_context(tenant uuid,wanted_instance text)
RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $context$
BEGIN
 IF wanted_instance!~'^[0-9a-f]{32}$'
 OR tenant::text IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')
 OR wanted_instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR NOT EXISTS(SELECT 1 FROM public.organizations WHERE id=tenant)
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=wanted_instance) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery intent producer context is unavailable';
 END IF;
END $context$;
REVOKE ALL ON FUNCTION public.require_recovery_intent_producer_context(uuid,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.prepare_recovery_journal_intent(tenant uuid,wanted_instance text,wanted_event text,wanted_envelope bytea)
RETURNS bytea LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $prepare$
DECLARE j jsonb; ciphertext bytea; canonical bytea; existing bytea; existing_org uuid;
 expected_metadata text:=''; expected_fields integer:=0; expected_sequence text;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF wanted_event!~'^[0-9a-f]{32}$' OR octet_length(wanted_envelope) NOT BETWEEN 2 AND 65536 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 j:=convert_from(wanted_envelope,'UTF8')::jsonb;
 IF jsonb_typeof(j) IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 IF j ? 'expected_hash' THEN
  IF jsonb_typeof(j->'expected_hash') IS DISTINCT FROM 'string'
   OR ((j->>'expected_hash')~'^[0-9a-f]{64}$') IS NOT TRUE THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected hash';
  END IF;
  IF j->>'expected_hash'=repeat('0',64) THEN
   IF j ? 'expected_sequence' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='noncanonical recovery intent initial expectation';
   END IF;
   expected_fields:=1;
  ELSE
   expected_sequence:=j->>'expected_sequence';
   IF jsonb_typeof(j->'expected_sequence') IS DISTINCT FROM 'number'
    OR (expected_sequence~'^[1-9][0-9]{0,18}$') IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected sequence';
   END IF;
   IF expected_sequence::numeric>9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent expected sequence';
   END IF;
   expected_metadata:=format(',"expected_sequence":%s',expected_sequence);
   expected_fields:=2;
  END IF;
  expected_metadata:=expected_metadata||format(',"expected_hash":"%s"',j->>'expected_hash');
 ELSIF j ? 'expected_sequence' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='recovery intent expected hash is missing';
 END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(j))<>6+expected_fields OR j->'v' IS DISTINCT FROM '1'::jsonb
 OR j->>'instance' IS DISTINCT FROM wanted_instance OR j->>'event' IS DISTINCT FROM wanted_event
 OR ((j->>'key')~'^[0-9a-f]{32}$') IS NOT TRUE
 OR ((j->>'kind') IN('erase_subject','retention_floor','revoke_identity','admission_floor','receipt_cutover','membership_profile','human_change')) IS NOT TRUE
 OR (j->>'kind'='membership_profile' AND expected_fields=0)
 OR (j->>'kind'='human_change' AND expected_fields<>2)
 OR jsonb_typeof(j->'ciphertext') IS DISTINCT FROM 'string'
 OR ((j->>'ciphertext')~'^[A-Za-z0-9+/]*={0,2}$') IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent envelope';
 END IF;
 ciphertext:=decode(j->>'ciphertext','base64');
 IF octet_length(ciphertext) NOT BETWEEN 29 AND 32796
 OR replace(encode(ciphertext,'base64'),E'\n','') IS DISTINCT FROM j->>'ciphertext' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent ciphertext';
 END IF;
 canonical:=convert_to(format('{"v":1,"instance":"%s","event":"%s","key":"%s","kind":"%s"%s,"ciphertext":"%s"}',
 wanted_instance,wanted_event,j->>'key',j->>'kind',expected_metadata,j->>'ciphertext'),'UTF8');
 IF canonical IS DISTINCT FROM wanted_envelope THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='noncanonical recovery intent envelope';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago/recovery/intent/'||wanted_instance||'/'||wanted_event,0));
 SELECT i.organization_id,i.envelope INTO existing_org,existing FROM public.recovery_journal_intents i
 WHERE i.instance=wanted_instance AND i.event_id=wanted_event FOR UPDATE;
 IF FOUND THEN
  IF existing_org IS DISTINCT FROM tenant THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery intent scope is unavailable';
  END IF;
  RETURN existing;
 END IF;
 IF j->>'kind'='human_change' THEN
 IF NOT EXISTS(
  SELECT 1 FROM ONLY public.recovery_human_genesis_binding g
  JOIN ONLY public.recovery_membership_binding b USING(instance,epoch)
  CROSS JOIN ONLY public.membership_recovery_profile p CROSS JOIN ONLY public.recovery_journal_checkpoint c
  WHERE g.instance=wanted_instance AND p.singleton AND p.epoch=g.epoch AND c.singleton AND c.instance=g.instance
  AND b.sequence<g.sequence AND g.sequence<=c.sequence AND c.sequence<=expected_sequence::bigint) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='human change requires its applied local profile and genesis';
 END IF;
 END IF;
 INSERT INTO public.recovery_journal_intents(instance,event_id,envelope,created_at,organization_id)
 VALUES(wanted_instance,wanted_event,canonical,clock_timestamp(),tenant);
 RETURN canonical;
END $prepare$;
REVOKE ALL ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_intent_status(tenant uuid,wanted_instance text,wanted_event text)
RETURNS TABLE(envelope bytea,record bytea) LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $status$
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF wanted_event!~'^[0-9a-f]{32}$' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery intent identity';
 END IF;
 RETURN QUERY SELECT i.envelope,i.record FROM public.recovery_journal_intents i
 WHERE i.instance=wanted_instance AND i.event_id=wanted_event AND i.organization_id=tenant;
END $status$;
REVOKE ALL ON FUNCTION public.recovery_journal_intent_status(uuid,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_retention_floor(tenant uuid,wanted_instance text,family text)
RETURNS bigint LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $floor$
DECLARE source_relation oid; source_function oid; floor_relation oid; source_column text; floor_at timestamptz;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 IF family='business' THEN
  source_relation:=to_regclass('public.settings'); source_function:=to_regprocedure('public.advance_conversation_read_floor()');
  floor_relation:=to_regclass('public.conversation_read_floors'); source_column:='retention_days';
 ELSIF family='identity' THEN
  source_relation:=to_regclass('public.privacy_settings'); source_function:=to_regprocedure('public.advance_identity_read_floor()');
  floor_relation:=to_regclass('public.identity_read_floors'); source_column:='configuration';
 ELSE
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid recovery retention family';
 END IF;
 -- A parent update can advance several identity floors. Until every affected
 -- tenant is captured in one intent transaction, refuse a partial journal ACK.
 IF family='identity' AND EXISTS(SELECT 1 FROM public.organizations
 WHERE parent_id=tenant OR (id=tenant AND parent_id IS NOT NULL)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention hierarchy is unavailable';
 END IF;
 IF source_relation IS NULL OR source_function IS NULL OR floor_relation IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=floor_relation AND c.relkind='r' AND c.relpersistence='p'
 AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=source_function AND p.proowner=current_user::regrole AND p.prosecdef)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=source_relation AND t.tgfoid=source_function
 AND NOT t.tgisinternal AND t.tgenabled='O' AND NOT t.tgdeferrable AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgtype=CASE family WHEN 'business' THEN 17 ELSE 25 END
 AND cardinality(t.tgattr)=1 AND t.tgattr[0]=(SELECT attnum FROM pg_attribute WHERE attrelid=source_relation AND attname=source_column)) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention floor is unavailable';
 END IF;
 IF family='business' THEN
  SELECT retained_after INTO floor_at FROM public.conversation_read_floors WHERE organization_id=tenant;
 ELSE
  SELECT retained_after INTO floor_at FROM public.identity_read_floors WHERE organization_id=tenant;
 END IF;
 IF NOT FOUND OR floor_at IS NULL OR NOT isfinite(floor_at) OR floor_at<='1970-01-01 UTC'::timestamptz OR floor_at>clock_timestamp() THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery retention floor is unavailable';
 END IF;
 RETURN (extract(epoch FROM floor_at)*1000000)::bigint;
END $floor$;
REVOKE ALL ON FUNCTION public.recovery_journal_retention_floor(uuid,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.recovery_journal_membership_epoch(tenant uuid,wanted_instance text)
RETURNS uuid LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS $membership_epoch$
DECLARE local_epoch uuid; accepted_epoch uuid;
BEGIN
 PERFORM public.require_recovery_intent_producer_context(tenant,wanted_instance);
 SELECT epoch INTO local_epoch FROM ONLY public.membership_recovery_profile WHERE singleton;
 SELECT epoch INTO accepted_epoch FROM ONLY public.recovery_membership_binding WHERE instance=wanted_instance AND sequence>0 AND octet_length(record_hash)=32;
 IF local_epoch IS NULL OR accepted_epoch IS DISTINCT FROM local_epoch THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery membership profile is not bound';
 END IF;
 RETURN local_epoch;
END $membership_epoch$;
REVOKE ALL ON FUNCTION public.recovery_journal_membership_epoch(uuid,text) FROM PUBLIC;
