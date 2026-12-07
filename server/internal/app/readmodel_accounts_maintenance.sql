CREATE OR REPLACE FUNCTION public.purge_readmodel_account_keys(tenant uuid,identity_days integer,limit_count integer)
RETURNS bigint LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $purge$
DECLARE cutoff timestamptz; removed bigint; more bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 IF identity_days NOT BETWEEN 7 AND 1095 OR limit_count NOT BETWEEN 1 AND 5000 THEN
  RAISE EXCEPTION 'invalid account purge scope' USING ERRCODE='22023';
 END IF;
 cutoff:=public.effective_identity_read_cutoff(tenant,statement_timestamp()-identity_days*interval '24 hours');
 WITH due AS MATERIALIZED (
  SELECT a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key FROM public.readmodel_presence_account_hours a
  WHERE a.organization_id=tenant AND a.last_seen<cutoff ORDER BY a.last_seen,a.device_id,a.bucket_start,a.provider,a.user_key
  LIMIT limit_count FOR UPDATE SKIP LOCKED
 ) DELETE FROM public.readmodel_presence_account_hours a USING due d
 WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(d.organization_id,d.device_id,d.bucket_start,d.provider,d.user_key);
 GET DIAGNOSTICS removed=ROW_COUNT;
 WITH due AS MATERIALIZED (
  SELECT a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key FROM public.readmodel_presence_account_days a
  WHERE a.organization_id=tenant AND a.last_seen<cutoff ORDER BY a.last_seen,a.device_id,a.bucket_start,a.provider,a.user_key
  LIMIT (limit_count-removed) FOR UPDATE SKIP LOCKED
 ) DELETE FROM public.readmodel_presence_account_days a USING due d
 WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(d.organization_id,d.device_id,d.bucket_start,d.provider,d.user_key);
 GET DIAGNOSTICS more=ROW_COUNT;
 RETURN removed+more;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private account retention failed' USING ERRCODE=SQLSTATE;
END $purge$;

-- The API keeps its MFA, permission and final audit transaction. Only the fact
-- deletion and its exact derived key cleanup need this private-storage helper.
CREATE OR REPLACE FUNCTION public.erase_subject_facts_with_readmodels(tenant uuid,subject_id uuid)
RETURNS bigint LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=force_custom_plan AS $erase$
DECLARE removed bigint;
BEGIN
 IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION 'projection organization scope mismatch' USING ERRCODE='42501';
 END IF;
 -- Reentrant for the API's existing exclusive barrier; direct internal callers
 -- must also exclude publishers and expiry cleanup before touching any rows.
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago-barrier:'||tenant::text,0));
 WITH erased AS (
  DELETE FROM public.shadow_events e WHERE e.organization_id=tenant AND e.collaborator_id=subject_id
  RETURNING e.organization_id,e.device_id,e.id,e.occurred_at,e.provider,e.user_key
 ), markers AS (
  INSERT INTO public.shadow_erased_events(organization_id,device_id,event_id,expires_at)
  SELECT e.organization_id,e.device_id,e.id,e.occurred_at+interval '1096 days' FROM erased e ON CONFLICT DO NOTHING RETURNING event_id
 ), hour_keys AS MATERIALIZED (
  SELECT DISTINCT e.organization_id,e.device_id,date_trunc('hour',e.occurred_at,'UTC') bucket_start,e.provider,e.user_key FROM erased e WHERE e.user_key<>''
 ), day_keys AS MATERIALIZED (
  SELECT DISTINCT e.organization_id,e.device_id,date_trunc('day',e.occurred_at,'UTC') bucket_start,e.provider,e.user_key FROM erased e WHERE e.user_key<>''
 ), forgotten_hours AS (
  DELETE FROM public.readmodel_presence_account_hours a USING hour_keys k
  WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(k.organization_id,k.device_id,k.bucket_start,k.provider,k.user_key)
  RETURNING a.organization_id
 ), forgotten_days AS (
  DELETE FROM public.readmodel_presence_account_days a USING day_keys k
  WHERE (a.organization_id,a.device_id,a.bucket_start,a.provider,a.user_key)=(k.organization_id,k.device_id,k.bucket_start,k.provider,k.user_key)
  RETURNING a.organization_id
 ) SELECT count(*) INTO removed FROM erased;
 RETURN removed;
EXCEPTION WHEN OTHERS THEN
 RAISE EXCEPTION 'private subject fact erasure failed' USING ERRCODE=SQLSTATE;
END $erase$;
REVOKE ALL ON FUNCTION public.purge_readmodel_account_keys(uuid,integer,integer),public.erase_subject_facts_with_readmodels(uuid,uuid) FROM PUBLIC;
